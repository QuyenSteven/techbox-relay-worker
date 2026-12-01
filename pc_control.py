#!/usr/bin/env python3
"""Explicit Windows desktop operations, using the current user's interactive session.

Pass one JSON request through stdin, --request-file, or --request-json. Every
targeted action requires the fresh target returned by inventory/inspect/focus.
All project workers share one per-user, per-session Windows desktop mutex.
This is a desktop tool, not a sandbox, unattended login service, or UAC bypass.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from file_ops import _resolve


MAX_REQUEST_BYTES = 65536
MAX_RESPONSE_BYTES = 60000
TARGET_TTL_SECONDS = 120
OPERATIONS = frozenset({"capabilities", "inventory", "launch", "inspect", "focus",
                        "click", "type", "keys", "read", "screenshot", "close", "agent-help"})
TARGETED = frozenset({"focus", "click", "type", "keys", "read", "screenshot", "close"})
KEYS = {"ENTER", "TAB", "ESCAPE", "BACKSPACE", "DELETE", "SPACE", "LEFT", "RIGHT",
        "UP", "DOWN", "HOME", "END", "PAGEUP", "PAGEDOWN", "INSERT"}
KEYS.update(chr(n) for n in range(ord("A"), ord("Z") + 1))
KEYS.update(str(n) for n in range(10))
KEYS.update("F" + str(n) for n in range(1, 13))
MODIFIERS = {"CTRL", "ALT", "SHIFT"}


class ControlError(ValueError):
    """The requested desktop operation was rejected or could not be verified."""


def _text(value, name, limit, *, empty=False):
    if not isinstance(value, str) or (not value and not empty) or len(value) > limit or "\0" in value:
        raise ControlError(f"{name} must be text of at most {limit} characters")
    return value


def _integer(value, name, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ControlError(f"{name} must be an integer between {low} and {high}")
    return value


def _hash(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ControlError("A fresh fingerprint from inspect/inventory is required")
    return value


def _target(value, now):
    if not isinstance(value, dict):
        raise ControlError("target from inspect/inventory is required")
    result = {"hwnd": _integer(value.get("hwnd"), "hwnd", 1, 2**63 - 1),
              "pid": _integer(value.get("pid"), "pid", 1, 2**32 - 1),
              "started": _text(value.get("started"), "started", 32),
              "fingerprint": _hash(value.get("fingerprint"))}
    observed = value.get("observed_at")
    if (type(observed) not in (int, float) or not math.isfinite(observed)
            or not 0 <= now - observed <= TARGET_TTL_SECONDS):
        raise ControlError("Window observation expired; inspect the window again")
    result["observed_at"] = observed
    return result


def _element(value):
    if not isinstance(value, dict):
        raise ControlError("element selector from inspect is required")
    identity = value.get("runtime_id")
    if (not isinstance(identity, list) or not 1 <= len(identity) <= 32
            or any(type(n) is not int or not -(2**31) <= n < 2**31 for n in identity)):
        raise ControlError("Invalid UI Automation runtime_id")
    return {"runtime_id": identity, "fingerprint": _hash(value.get("fingerprint"))}


def validate_request(request, workspace: Path, *, now=None):
    """Validate before invoking Windows; ignore no unknown operation arguments."""
    if (not isinstance(request, dict) or not isinstance(request.get("operation"), str)
            or request["operation"] not in OPERATIONS):
        raise ControlError("Unknown desktop operation")
    workspace = Path(workspace)
    if not workspace.is_absolute() or not workspace.is_dir():
        raise ControlError("workspace must be an existing absolute directory")
    workspace = workspace.resolve(strict=True)
    operation = request["operation"]
    fields = {
        "capabilities": set(), "inventory": {"match", "limit"},
        "launch": {"app_id", "executable", "args"},
        "inspect": {"hwnd", "pid", "max_nodes", "max_depth"},
        "focus": {"target"}, "click": {"target", "element", "point", "button"},
        "type": {"target", "element", "text", "mode"}, "keys": {"target", "keys"},
        "read": {"target", "element", "max_characters"},
        "screenshot": {"target", "path"}, "close": {"target"},
        "agent-help": {"agent"},
    }[operation]
    if set(request) - fields - {"operation"}:
        raise ControlError("Unexpected arguments for this operation")
    result = {"operation": operation, "workspace": str(workspace)}
    if operation in TARGETED:
        result["target"] = _target(request.get("target"), time.time() if now is None else now)
    if operation == "inventory":
        result.update(match=_text(request.get("match", ""), "match", 100, empty=True),
                      limit=_integer(request.get("limit", 40), "limit", 1, 80))
    elif operation == "inspect":
        result.update(hwnd=_integer(request.get("hwnd"), "hwnd", 1, 2**63 - 1),
                      max_nodes=_integer(request.get("max_nodes", 40), "max_nodes", 1, 80),
                      max_depth=_integer(request.get("max_depth", 6), "max_depth", 0, 8))
        if "pid" in request:
            result["pid"] = _integer(request["pid"], "pid", 1, 2**32 - 1)
    elif operation == "launch":
        if ("app_id" in request) == ("executable" in request):
            raise ControlError("Specify exactly one installed app_id or absolute executable")
        if "app_id" in request:
            result["app_id"] = _text(request["app_id"], "app_id", 1024)
            if "args" in request:
                raise ControlError("AppID launch does not accept arguments")
        else:
            executable = Path(_text(request["executable"], "executable", 2048))
            if not executable.is_absolute() or not executable.is_file() or executable.suffix.lower() != ".exe":
                raise ControlError("executable must name an existing absolute .exe file")
            args = request.get("args", [])
            if not isinstance(args, list) or len(args) > 32:
                raise ControlError("args must be a list of at most 32 strings")
            for item in args:
                _text(item, "argument", 2048, empty=True)
            result.update(executable=str(executable), arguments=subprocess.list2cmdline(args))
    elif operation == "click":
        if ("element" in request) == ("point" in request):
            raise ControlError("click requires exactly one element or window-relative point")
        button = request.get("button", "left")
        if button not in ("left", "right"):
            raise ControlError("button must be left or right")
        result["button"] = button
        if "element" in request:
            result["element"] = _element(request["element"])
        else:
            point = request["point"]
            if not isinstance(point, dict) or set(point) != {"x", "y"}:
                raise ControlError("point requires x and y offsets within the observed window")
            result["point"] = {axis: _integer(point[axis], axis, 0, 32767) for axis in ("x", "y")}
    elif operation in ("type", "read"):
        result["element"] = _element(request.get("element"))
        if operation == "type":
            result["text"] = _text(request.get("text"), "text", 4096, empty=True)
            mode = request.get("mode", "replace")
            if mode not in ("replace", "insert"):
                raise ControlError("type mode must be replace or insert")
            result["mode"] = mode
        else:
            result["max_characters"] = _integer(request.get("max_characters", 2048), "max_characters", 1, 4096)
    elif operation == "keys":
        keys = request.get("keys")
        if (not isinstance(keys, list) or not 1 <= len(keys) <= 4
                or any(not isinstance(key, str) for key in keys)
                or len(set(keys)) != len(keys) or keys[-1] not in KEYS
                or any(key not in MODIFIERS for key in keys[:-1])):
            raise ControlError("keys requires optional CTRL/ALT/SHIFT followed by one supported key")
        result["keys"] = keys
    elif operation == "screenshot":
        try:
            path = _resolve(request.get("path"), [workspace], writing=True)
        except (ValueError, OSError) as exc:
            raise ControlError(str(exc)) from exc
        if path.suffix.lower() != ".png" or path.exists():
            raise ControlError("screenshot requires a new .png path inside workspace")
        result["path"] = str(path)
    elif operation == "agent-help":
        if request.get("agent") != "dsh":
            raise ControlError("Only DSH capability/help discovery is implemented")
        result["agent"] = "dsh"
    return result


# This source is fixed program code. The request is a separate JSON value passed
# as a parameter; user text is never interpolated into PowerShell or CMD source.
POWERSHELL_SOURCE = r'''
param($request)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$mutex = $null
$held = $false
function Stop-Control([string]$code) { throw ('TECHBOX:' + $code) }
function Digest($value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($value | ConvertTo-Json -Compress -Depth 12)))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Clip([string]$value, [int]$limit) { if ($value.Length -gt $limit) { return $value.Substring(0,$limit) }; return $value }
$native = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class TechboxDesktop {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left,Top,Right,Bottom; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X,Y; public POINT(int x,int y) { X=x;Y=y; } }
    [StructLayout(LayoutKind.Sequential)] public struct MOUSEINPUT { public int dx,dy; public uint mouseData,dwFlags,time; public UIntPtr extra; }
    [StructLayout(LayoutKind.Sequential)] public struct KEYBDINPUT { public ushort vk,scan; public uint flags,time; public UIntPtr extra; }
    [StructLayout(LayoutKind.Explicit)] public struct UNION { [FieldOffset(0)] public MOUSEINPUT mouse; [FieldOffset(0)] public KEYBDINPUT key; }
    [StructLayout(LayoutKind.Sequential)] public struct INPUT { public uint type; public UNION data; }
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc p,IntPtr l);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h,out RECT r);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder s,int n);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h,StringBuilder s,int n);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int n);
    [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h,IntPtr after,int x,int y,int cx,int cy,uint flags);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(POINT p);
    [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr h,uint f);
    [DllImport("user32.dll")] static extern bool SetCursorPos(int x,int y);
    [DllImport("user32.dll")] static extern short GetAsyncKeyState(int k);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr h,uint m,IntPtr w,IntPtr l,uint flags,uint timeout,out UIntPtr result);
    [DllImport("user32.dll",EntryPoint="GetWindowLongW")] static extern int GetWindowStyle(IntPtr h,int index);
    [DllImport("user32.dll",SetLastError=true)] static extern uint SendInput(uint n,INPUT[] inputs,int size);
    public static IntPtr[] Windows() { var list=new List<IntPtr>(); EnumWindows(delegate(IntPtr h,IntPtr l) { if(IsWindowVisible(h)) list.Add(h);return true; },IntPtr.Zero);return list.ToArray(); }
    public static string Title(IntPtr h) { var s=new StringBuilder(257);GetWindowText(h,s,s.Capacity);return s.ToString(); }
    public static string Class(IntPtr h) { var s=new StringBuilder(129);GetClassName(h,s,s.Capacity);return s.ToString(); }
    public static bool NativePassword(int nativeHandle) {
        if(nativeHandle==0) return false;var h=new IntPtr((long)(uint)nativeHandle);
        if(Class(h).IndexOf("EDIT",StringComparison.OrdinalIgnoreCase)<0) return false;
        if((GetWindowStyle(h,-16)&0x20)!=0) return true;
        UIntPtr mask;
        if(SendMessageTimeout(h,0xD2,IntPtr.Zero,IntPtr.Zero,0x22,200,out mask)==IntPtr.Zero) throw new Exception("TECHBOX:PASSWORD_STATE_UNAVAILABLE");
        return mask.ToUInt64()!=0;
    }
    public static void Foreground(IntPtr h) { if(!IsWindow(h)||GetForegroundWindow()!=h) throw new Exception("TECHBOX:FOREGROUND_CHANGED"); }
    public static void ModifiersReleased() { foreach(int k in new int[]{16,17,18,91,92}) if((GetAsyncKeyState(k)&0x8000)!=0) throw new Exception("TECHBOX:PHYSICAL_MODIFIER_HELD"); }
    static void Emit(INPUT[] a) { if(SendInput((uint)a.Length,a,Marshal.SizeOf(typeof(INPUT)))!=a.Length) throw new Exception("TECHBOX:INPUT_BLOCKED_OR_PARTIAL"); }
    static INPUT Key(ushort vk,ushort scan,uint flags) { var i=new INPUT();i.type=1;i.data.key.vk=vk;i.data.key.scan=scan;i.data.key.flags=flags;return i; }
    public static void Type(IntPtr h,string text,Func<bool> focusGuard) {
        ModifiersReleased();
        for(int index=0;index<text.Length;index++) {
            Foreground(h);if(!focusGuard()) throw new Exception("TECHBOX:FOCUSED_ELEMENT_CHANGED");
            char c=text[index];
            if(char.IsHighSurrogate(c)&&index+1<text.Length&&char.IsLowSurrogate(text[index+1])) {
                char low=text[++index];Emit(new INPUT[]{Key(0,c,4),Key(0,c,6),Key(0,low,4),Key(0,low,6)});
            } else Emit(new INPUT[]{Key(0,c,4),Key(0,c,6)});
        }
    }
    public static void Keys(IntPtr h,ushort[] keys,Func<bool> focusGuard) {
        ModifiersReleased();var held=new List<ushort>();
        try { foreach(ushort k in keys) { Foreground(h);if(!focusGuard()) throw new Exception("TECHBOX:FOCUSED_ELEMENT_CHANGED");Emit(new INPUT[]{Key(k,0,0)});held.Add(k); } }
        finally { held.Reverse();foreach(ushort k in held) Emit(new INPUT[]{Key(k,0,2)}); }
    }
    public static void Click(IntPtr h,int x,int y,bool right) {
        Foreground(h);ModifiersReleased();
        if(GetAncestor(WindowFromPoint(new POINT(x,y)),2)!=h) throw new Exception("TECHBOX:POINT_OCCLUDED_OR_OUTSIDE_TARGET");
        if(!SetCursorPos(x,y)) throw new Exception("TECHBOX:CURSOR_MOVE_FAILED");
        Foreground(h);
        if(GetAncestor(WindowFromPoint(new POINT(x,y)),2)!=h) throw new Exception("TECHBOX:POINT_OCCLUDED_OR_OUTSIDE_TARGET");
        var down=new INPUT();down.type=0;down.data.mouse.dwFlags=right?8u:2u;
        var up=down;up.data.mouse.dwFlags=right?16u:4u;Emit(new INPUT[]{down,up});
    }
    public static bool FocusCaption(IntPtr h) {
        ModifiersReleased();RECT rect;if(!GetWindowRect(h,out rect)||!IsWindowVisible(h)) return false;
        foreach(int offset in new int[]{16,24,32,40}) foreach(int numerator in new int[]{1,2}) {
            int x=rect.Left+(rect.Right-rect.Left)*numerator/3,y=rect.Top+offset;
            if(y>=rect.Bottom||GetAncestor(WindowFromPoint(new POINT(x,y)),2)!=h) continue;
            UIntPtr hit;var point=new IntPtr(unchecked((int)(((uint)(ushort)y<<16)|(ushort)x)));
            if(SendMessageTimeout(h,0x84,IntPtr.Zero,point,0x22,200,out hit)==IntPtr.Zero||hit.ToUInt64()!=2) continue;
            if(!SetCursorPos(x,y)) return false;
            if(GetAncestor(WindowFromPoint(new POINT(x,y)),2)!=h) return false;
            if(SendMessageTimeout(h,0x84,IntPtr.Zero,point,0x22,200,out hit)==IntPtr.Zero||hit.ToUInt64()!=2) return false;
            var down=new INPUT();down.type=0;down.data.mouse.dwFlags=2;var up=down;up.data.mouse.dwFlags=4;
            Emit(new INPUT[]{down,up});
            for(int attempt=0;attempt<10;attempt++) { if(GetForegroundWindow()==h) return true;System.Threading.Thread.Sleep(20); }
            return false;
        }
        return false;
    }
}
'@
function Snapshot([IntPtr]$window) {
    if (-not [TechboxDesktop]::IsWindow($window)) { Stop-Control 'WINDOW_GONE' }
    $windowPid = [uint32]0
    [void][TechboxDesktop]::GetWindowThreadProcessId($window,[ref]$windowPid)
    $process = [Diagnostics.Process]::GetProcessById($windowPid)
    try { $started = $process.StartTime.ToUniversalTime().Ticks.ToString(); $processName = $process.ProcessName }
    finally { $process.Dispose() }
    $rect = [TechboxDesktop+RECT]::new()
    if (-not [TechboxDesktop]::GetWindowRect($window,[ref]$rect)) { Stop-Control 'WINDOW_RECT_UNAVAILABLE' }
    $identity = [ordered]@{ hwnd=$window.ToInt64();pid=[long]$windowPid;started=$started;title=[TechboxDesktop]::Title($window);class=[TechboxDesktop]::Class($window);rect=@($rect.Left,$rect.Top,$rect.Right,$rect.Bottom) }
    $identity['fingerprint'] = Digest $identity
    $identity['observed_at'] = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
    $identity['process'] = $processName
    return $identity
}
function Checked-Target {
    $old = $request.target
    $age = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000.0 - [double]$old.observed_at
    if ($age -lt 0 -or $age -gt 120) { Stop-Control 'TARGET_EXPIRED' }
    $fresh = Snapshot ([IntPtr][long]$old.hwnd)
    if ($fresh.pid -ne $old.pid -or $fresh.started -ne $old.started -or $fresh.fingerprint -cne $old.fingerprint) { Stop-Control 'TARGET_CHANGED_INSPECT_AGAIN' }
    return $fresh
}
function Load-UIA {
    Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes,UIAutomationClientsideProviders
    $provider=[AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {$_.GetName().Name -eq 'UIAutomationClientsideProviders'} | Select-Object -First 1
    if ($null -eq $provider) { Stop-Control 'UIA_CLIENT_PROVIDERS_UNAVAILABLE' }
    # UIA's legacy stack inspection needs a real declaring type, not a PowerShell dynamic frame.
    $bootstrap=@'
public static class TechboxUiaBootstrap {
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    public static void Register(System.Reflection.AssemblyName provider) {
        System.Windows.Automation.ClientSettings.RegisterClientSideProviderAssembly(provider);
    }
}
'@
    Add-Type -TypeDefinition $bootstrap -ReferencedAssemblies ([Windows.Automation.ClientSettings].Assembly.Location)
    [TechboxUiaBootstrap]::Register($provider.GetName())
}
function Is-Password($element) {
    if ($null -eq $element) { return $true }
    return ($element.Current.IsPassword -or [TechboxDesktop]::NativePassword($element.Current.NativeWindowHandle))
}
function Element-Info($element) {
    $current = $element.Current
    $rectangle = $current.BoundingRectangle
    $isPassword = Is-Password $element
    $bounds=@(0,0,0,0)
    if (-not $rectangle.IsEmpty) { $bounds=@([int]$rectangle.Left,[int]$rectangle.Top,[int]$rectangle.Right,[int]$rectangle.Bottom) }
    $info = [ordered]@{ runtime_id=@($element.GetRuntimeId());name='';automation_id=(Clip $current.AutomationId 96);control_type=$current.ControlType.ProgrammaticName;class=(Clip $current.ClassName 64);enabled=$current.IsEnabled;offscreen=($current.IsOffscreen -or $rectangle.IsEmpty);password=$isPassword;rect=$bounds }
    if (-not $isPassword) { $info.name = Clip $current.Name 160 }
    $fingerprint = Digest $info
    $info['selector'] = @{runtime_id=$info.runtime_id;fingerprint=$fingerprint}
    $info.Remove('runtime_id')
    return $info
}
function Walk($root, [int]$maximum, [int]$depthLimit, $wanted) {
    $queue = [Collections.Queue]::new()
    $queue.Enqueue(@{element=$root;depth=0})
    $nodes = [Collections.Generic.List[object]]::new()
    $walker = [Windows.Automation.TreeWalker]::ControlViewWalker
    $examined = 0
    while ($queue.Count -and $examined -lt $maximum) {
        $entry = $queue.Dequeue(); $element=$entry.element; $examined++
        $info = Element-Info $element
        if ($null -ne $wanted -and (($info.selector.runtime_id -join ',') -ceq ($wanted.runtime_id -join ','))) {
            if ($info.selector.fingerprint -cne $wanted.fingerprint) { Stop-Control 'ELEMENT_CHANGED_INSPECT_AGAIN' }
            if ($info.password) { Stop-Control 'PASSWORD_CONTROL_REFUSED' }
            return $element
        }
        $info['depth']=$entry.depth; $nodes.Add($info)
        if ($entry.depth -lt $depthLimit -and -not $info.password) {
            $child=$walker.GetFirstChild($element)
            while ($null -ne $child -and $queue.Count + $examined -lt $maximum) {
                $queue.Enqueue(@{element=$child;depth=$entry.depth+1})
                $child=$walker.GetNextSibling($child)
            }
        }
    }
    if ($null -ne $wanted) { Stop-Control 'ELEMENT_NOT_IN_BOUNDED_TREE' }
    return @{nodes=@($nodes.ToArray());limited=($examined -ge $maximum);max_depth=$depthLimit}
}
try {
    if ([string]$ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { Stop-Control 'POWERSHELL_FULL_LANGUAGE_REQUIRED' }
    Add-Type -TypeDefinition $native
    [void][TechboxDesktop]::SetProcessDPIAware()
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $security=[Security.AccessControl.MutexSecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    $security.AddAccessRule([Security.AccessControl.MutexAccessRule]::new($sid,[Security.AccessControl.MutexRights]::FullControl,[Security.AccessControl.AccessControlType]::Allow))
    $created=$false
    $mutex=[Threading.Mutex]::new($false,('Local\TechboxRelay.Desktop.'+$sid.Value),[ref]$created,$security)
    try { $held=$mutex.WaitOne(2000) } catch [Threading.AbandonedMutexException] { $held=$true }
    if (-not $held) { Stop-Control 'DESKTOP_BUSY' }
    $op=[string]$request.operation
    if ($op -eq 'capabilities') {
        Load-UIA
        Add-Type -AssemblyName System.Drawing
        $reply=@{operations=@('inventory','launch','inspect','focus','click','type','keys','read','screenshot','close','agent-help');session_id=[Diagnostics.Process]::GetCurrentProcess().SessionId;desktop_lock='per-user per-session named mutex';target_ttl_seconds=120;max_nodes=80;agent_execution='Use explicit native CLI/API; agent-help only discovers DSH help';limitations=@('Interactive unlocked desktop required for input','No UAC or higher-integrity control','UI Automation provider coverage varies','Screenshots capture the visible window rectangle; obscured pixels are not reconstructed','Native action timeout has unknown outcome; inspect before retry')}
    } elseif ($op -eq 'inventory') {
        $windows=[Collections.Generic.List[object]]::new();$windowLimited=$false
        foreach ($window in [TechboxDesktop]::Windows()) {
            try { $snapshot=Snapshot $window } catch { continue }
            if ($snapshot.title -eq '') { continue }
            if ($request.match -ne '' -and (($snapshot.title+' '+$snapshot.process).IndexOf([string]$request.match,[StringComparison]::OrdinalIgnoreCase) -lt 0)) { continue }
            if ($windows.Count -ge $request.limit) { $windowLimited=$true;break }
            $windows.Add($snapshot)
        }
        $apps=@(Get-StartApps | Where-Object { $request.match -eq '' -or ($_.Name+' '+$_.AppID).IndexOf([string]$request.match,[StringComparison]::OrdinalIgnoreCase) -ge 0 } | Select-Object -First ($request.limit+1) Name,AppID)
        $reply=@{windows=@($windows.ToArray());windows_limited=$windowLimited;apps=@($apps | Select-Object -First $request.limit);apps_limited=($apps.Count -gt $request.limit)}
    } elseif ($op -eq 'launch') {
        $start=[Diagnostics.ProcessStartInfo]::new();$start.UseShellExecute=$false;$start.WorkingDirectory=$request.workspace
        if ($request.app_id) {
            $found=@(Get-StartApps | Where-Object { $_.AppID -ceq $request.app_id })
            if (-not $found.Count) { Stop-Control 'APP_ID_NOT_INSTALLED' }
            if ($request.app_id.Contains('"')) { Stop-Control 'INVALID_APP_ID' }
            $start.FileName=Join-Path $env:SystemRoot 'explorer.exe';$start.Arguments='"shell:AppsFolder\'+$request.app_id+'"'
        } else { $start.FileName=$request.executable;$start.Arguments=$request.arguments }
        $launched=[Diagnostics.Process]::Start($start)
        $reply=@{launch_requested=$true;launcher_pid=$launched.Id;next='inventory then inspect the actual application window'}
        $launched.Dispose()
    } elseif ($op -eq 'agent-help') {
        $command=Get-Command dsh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $command) { Stop-Control 'DSH_NOT_ON_PATH' }
        $help=(& $command.Source headless --help 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) { Stop-Control 'DSH_HELP_FAILED' }
        $reply=@{agent='dsh';executable=$command.Source;headless_help=(Clip $help 12000);model_request_sent=$false}
    } elseif ($op -eq 'inspect') {
        $window=[IntPtr][long]$request.hwnd;$target=Snapshot $window
        if ($request.pid -and $request.pid -ne $target.pid) { Stop-Control 'WINDOW_PID_CHANGED' }
        Load-UIA
        $root=[Windows.Automation.AutomationElement]::FromHandle($window)
        $tree=Walk $root $request.max_nodes $request.max_depth $null
        $after=Snapshot $window
        if ($after.fingerprint -cne $target.fingerprint) { Stop-Control 'TARGET_CHANGED_INSPECT_AGAIN' }
        $reply=@{target=$after;tree=$tree}
    } else {
        $target=Checked-Target;$window=[IntPtr][long]$target.hwnd
        if ($op -eq 'focus') {
            if ([TechboxDesktop]::IsIconic($window)) { [void][TechboxDesktop]::ShowWindow($window,9) }
            [void][TechboxDesktop]::SetForegroundWindow($window)
            $method='SetForegroundWindow'
            if ([TechboxDesktop]::GetForegroundWindow() -ne $window) {
                if (-not [TechboxDesktop]::SetWindowPos($window,[IntPtr]::Zero,0,0,0,0,0x53)) { Stop-Control 'WINDOW_RAISE_BLOCKED' }
                if (-not [TechboxDesktop]::FocusCaption($window)) { Stop-Control 'FOCUS_REQUIRES_VISIBLE_CAPTION' }
                $method='visible caption click'
            }
            [TechboxDesktop]::Foreground($window)
            $reply=@{action=$op;method=$method;target=(Snapshot $window)}
        } elseif ($op -eq 'close') {
            if (-not [TechboxDesktop]::PostMessage($window,0x0010,[IntPtr]::Zero,[IntPtr]::Zero)) { Stop-Control 'CLOSE_MESSAGE_BLOCKED' }
            $reply=@{close_requested=$true;closed=(-not [TechboxDesktop]::IsWindow($window));unsaved_changes_may_require_user=$true}
        } elseif ($op -eq 'screenshot') {
            [TechboxDesktop]::Foreground($window)
            Add-Type -AssemblyName System.Drawing,System.Windows.Forms
            $r=$target.rect;$width=$r[2]-$r[0];$height=$r[3]-$r[1]
            $bounds=[Windows.Forms.SystemInformation]::VirtualScreen
            if ($width -le 0 -or $height -le 0 -or [long]$width*$height -gt 16777216 -or $r[0] -lt $bounds.Left -or $r[1] -lt $bounds.Top -or $r[2] -gt $bounds.Right -or $r[3] -gt $bounds.Bottom) { Stop-Control 'SCREENSHOT_RECT_OUT_OF_BOUNDS' }
            $bitmap=[Drawing.Bitmap]::new($width,$height);$graphics=$null;$memory=$null;$file=$null;$createdFile=$false
            try {
                $graphics=[Drawing.Graphics]::FromImage($bitmap)
                $graphics.CopyFromScreen($r[0],$r[1],0,0,[Drawing.Size]::new($width,$height))
                [void](Checked-Target);[TechboxDesktop]::Foreground($window)
                $memory=[IO.MemoryStream]::new();$bitmap.Save($memory,[Drawing.Imaging.ImageFormat]::Png);$bytes=$memory.ToArray()
                $file=[IO.File]::Open($request.path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None);$createdFile=$true
                $file.Write($bytes,0,$bytes.Length);$file.Flush($true);$file.Dispose();$file=$null
                $sha=[Security.Cryptography.SHA256]::Create()
                try { $digest=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant() } finally { $sha.Dispose() }
                $reply=@{path=$request.path;width=$width;height=$height;bytes=$bytes.Length;sha256=$digest;capture='visible window rectangle';target=(Snapshot $window)}
            } catch {
                if ($null -ne $file) { $file.Dispose();$file=$null }
                if ($createdFile) { [IO.File]::Delete($request.path) }
                throw
            } finally { if ($null -ne $file) {$file.Dispose()};if ($null -ne $memory) {$memory.Dispose()};if ($null -ne $graphics) {$graphics.Dispose()};$bitmap.Dispose() }
        } elseif ($op -eq 'keys') {
            [TechboxDesktop]::Foreground($window)
            Load-UIA
            $focused=[Windows.Automation.AutomationElement]::FocusedElement
            if (Is-Password $focused) { Stop-Control 'PASSWORD_OR_MISSING_FOCUS_REFUSED' }
            $focusedId=$focused.GetRuntimeId() -join ','
            $focusGuard=[Func[bool]]{ $live=[Windows.Automation.AutomationElement]::FocusedElement; return (-not (Is-Password $live) -and ($live.GetRuntimeId() -join ',') -ceq $focusedId) }
            $map=@{CTRL=17;ALT=18;SHIFT=16;ENTER=13;TAB=9;ESCAPE=27;BACKSPACE=8;DELETE=46;SPACE=32;LEFT=37;RIGHT=39;UP=38;DOWN=40;HOME=36;END=35;PAGEUP=33;PAGEDOWN=34;INSERT=45}
            $codes=@(foreach ($key in $request.keys) { if ($map.ContainsKey($key)) {$map[$key]} elseif ($key -match '^F([1-9]|1[0-2])$') {111+[int]$Matches[1]} else {[int][char]$key} })
            [TechboxDesktop]::Keys($window,[uint16[]]$codes,$focusGuard)
            $reply=@{action=$op;input_sent=$true;refresh_required=$true}
        } elseif ($op -eq 'click' -and $null -ne $request.point) {
            $r=$target.rect;$x=$r[0]+$request.point.x;$y=$r[1]+$request.point.y
            if ($x -ge $r[2] -or $y -ge $r[3]) { Stop-Control 'POINT_OUTSIDE_TARGET' }
            [TechboxDesktop]::Click($window,$x,$y,($request.button -eq 'right'))
            $reply=@{action=$op;input_sent=$true;refresh_required=$true}
        } else {
            Load-UIA
            $root=[Windows.Automation.AutomationElement]::FromHandle($window)
            $element=Walk $root 80 8 $request.element
            if ($op -ne 'read') {
                [void](Checked-Target);[TechboxDesktop]::Foreground($window)
                if (-not $element.Current.IsEnabled -or $element.Current.IsOffscreen) { Stop-Control 'ELEMENT_NOT_INTERACTABLE' }
            }
            $pattern=$null
            if (Is-Password $element) { Stop-Control 'PASSWORD_CONTROL_REFUSED' }
            if ($op -eq 'read') {
                if ($element.TryGetCurrentPattern([Windows.Automation.TextPattern]::Pattern,[ref]$pattern)) { $text=$pattern.DocumentRange.GetText($request.max_characters+1) }
                elseif ($element.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern,[ref]$pattern)) { $text=$pattern.Current.Value }
                else { $text=$element.Current.Name }
                $reply=@{text=(Clip $text $request.max_characters);limited=($text.Length -gt $request.max_characters)}
            } elseif ($op -eq 'click') {
                if ($request.button -eq 'left' -and $element.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern,[ref]$pattern)) { $pattern.Invoke();$method='UIAutomation.Invoke' }
                else {
                    $r=$element.Current.BoundingRectangle
                    [TechboxDesktop]::Click($window,[int]($r.Left+$r.Width/2),[int]($r.Top+$r.Height/2),($request.button -eq 'right'));$method='SendInput'
                }
                $reply=@{action=$op;method=$method;refresh_required=$true}
            } elseif ($op -eq 'type') {
                $hasValue=$element.TryGetCurrentPattern([Windows.Automation.ValuePattern]::Pattern,[ref]$pattern)
                if ($hasValue -and $pattern.Current.IsReadOnly) { Stop-Control 'ELEMENT_READ_ONLY' }
                if ($request.mode -eq 'replace') {
                    if (-not $hasValue) { Stop-Control 'REPLACE_UNSUPPORTED_USE_EXPLICIT_INSERT' }
                    $pattern.SetValue([string]$request.text);$method='UIAutomation.SetValue'
                } else {
                    $element.SetFocus();[TechboxDesktop]::Foreground($window)
                    $focused=[Windows.Automation.AutomationElement]::FocusedElement
                    if ((Is-Password $focused) -or ($focused.GetRuntimeId() -join ',') -cne ($element.GetRuntimeId() -join ',')) { Stop-Control 'FOCUSED_ELEMENT_CHANGED' }
                    $focusedId=$element.GetRuntimeId() -join ','
                    $focusGuard=[Func[bool]]{ $live=[Windows.Automation.AutomationElement]::FocusedElement; return (-not (Is-Password $live) -and ($live.GetRuntimeId() -join ',') -ceq $focusedId) }
                    [TechboxDesktop]::Type($window,[string]$request.text,$focusGuard);$method='SendInput.Unicode'
                }
                $reply=@{action=$op;method=$method;mode=$request.mode;characters=$request.text.Length;refresh_required=$true}
            } else { Stop-Control 'UNSUPPORTED_OPERATION' }
        }
    }
    @{ok=$true;result=$reply} | ConvertTo-Json -Depth 16 -Compress
} catch {
    $message=$_.Exception.ToString()
    $code='NATIVE_OPERATION_FAILED'
    if ($message -match 'TECHBOX:([A-Z_]+)') { $code=$Matches[1] }
    @{ok=$false;error=$code;error_type=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult} | ConvertTo-Json -Compress
    exit 1
} finally { if ($held) { $mutex.ReleaseMutex() };if ($null -ne $mutex) { $mutex.Dispose() } }
'''


def windows_backend(request):
    if sys.platform != "win32":
        raise ControlError("Desktop control requires Windows in the logged-in user's session")
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    # The bootstrap reads fixed source plus separate data. No request field is
    # evaluated as code, put on a shell command line, or used as a format string.
    bootstrap = ("[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);"
                 "$envelope=[Console]::In.ReadToEnd()|ConvertFrom-Json;"
                 "& ([scriptblock]::Create([string]$envelope.source)) $envelope.request")
    envelope = json.dumps({"source": POWERSHELL_SOURCE, "request": request}, ensure_ascii=True).encode("utf-8")
    try:
        completed = subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", bootstrap],
                                   input=envelope, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   timeout=35, check=False, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except subprocess.TimeoutExpired as exc:
        raise ControlError("Desktop operation timed out; its outcome is unknown. Inspect before retrying") from exc
    except OSError as exc:
        raise ControlError("Could not start Windows PowerShell") from exc
    if len(completed.stdout) > MAX_RESPONSE_BYTES:
        raise ControlError("Desktop result exceeds the output limit; reduce inspect/inventory limits")
    try:
        report = json.loads(completed.stdout.decode("utf-8-sig"))
    except (ValueError, UnicodeError) as exc:
        raise ControlError("Windows returned no valid bounded JSON result") from exc
    if not isinstance(report, dict) or type(report.get("ok")) is not bool:
        raise ControlError("Invalid desktop response")
    if not report["ok"] or completed.returncode:
        code = report.get("error", "NATIVE_OPERATION_FAILED")
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z_]{1,80}", code):
            code = "NATIVE_OPERATION_FAILED"
        raise ControlError(code)
    return report["result"]


def execute(request, workspace, *, backend=None):
    validated = validate_request(request, Path(workspace))
    result = (windows_backend if backend is None else backend)(validated)
    report = {"ok": True, "operation": validated["operation"], "result": result}
    if len(json.dumps(report, ensure_ascii=True, separators=(",", ":")).encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise ControlError("Desktop result exceeds the output limit")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--request-json")
    inputs.add_argument("--request-file", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.request_json is not None:
            raw = args.request_json.encode("utf-8")
        elif args.request_file is not None:
            request_path = _resolve(str(args.request_file), [Path(args.workspace).resolve(strict=True)])
            with request_path.open("rb") as stream:
                raw = stream.read(MAX_REQUEST_BYTES + 1)
        else:
            raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            raise ControlError("Request exceeds the 65536-byte limit")
        report = execute(json.loads(raw.decode("utf-8-sig")), args.workspace)
    except (ControlError, ValueError, OSError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=True))
        return 1
    print(json.dumps(report, ensure_ascii=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
