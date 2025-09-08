import os

import ida_bytes
import ida_funcs
import ida_nalt
import ida_ida
import ida_idp
import ida_typeinf
import idaapi
import idautils
import idc

LOG_ERROR = "error"
LOG_WARN = "warn"
LOG_INFO = "info"
LOG_DEBUG = "debug"


def log(message: str, file=None, level=LOG_INFO, callee=LOG_DEBUG):
    log = f"[KMDF][{level}] {message}\n"
    if callee:
        import inspect

        try:
            callee = inspect.stack()[1][3]
        except BaseException:
            callee = "unk"

        log = f"[KMDF][{level}][{callee}] {message}\n"

    if file:  # or level != LOG_INFO:
        if not file:
            file = level + ".txt"

        filepath = os.path.join(LOG_PATH, file)
        with open(filepath, "a+") as fh:
            fh.write(f"{message}\n")

    if file is None:
        idaapi.msg(log)


def apply_driver_globals() -> bool:
    log("Applying driver globals", level=LOG_INFO)

    names = idautils.Names()

    version_bind_ea = None
    for (ea, name) in names:
        if "WdfVersionBind" in name and "Class" not in name:
            version_bind_ea = ea
            break

    if version_bind_ea is None:
        return False
    
    log(f"Found WdfVersionBind at 0x{version_bind_ea:x}", level=LOG_INFO)

    args_addrs = None
    for xref in idautils.XrefsTo(version_bind_ea):
        # There could be several xrefs, not all in section .text,
        # and not all being a call. So we iterate to get a call.
        frm = xref.frm
        args_addrs = idaapi.get_arg_addrs(frm)
        if args_addrs is not None:
            break

    if args_addrs is None:
        return False

    log(f"Found args_addrs: {args_addrs}", level=LOG_INFO)

    if len(args_addrs) != 4:
        return False

    driver_globals = None
    for xref in idautils.XrefsFrom(args_addrs[3]):
        if xref.type == idaapi.ida_xref.fl_F:  # Fallthrough is irrelevant
            continue

        driver_globals = xref.to
        break

    if driver_globals is None:
        return False

    log(f"Found driver globals at 0x{driver_globals:x}", level=LOG_INFO)

    ok = idc.set_name(driver_globals, "WdfDriverGlobals", flags=idc.SN_NOCHECK|idc.SN_NON_WEAK)
    if not ok:
        # We need to unset a type because it seems to be wrong...
        to_unset = ida_bytes.prev_head(driver_globals, 0)
        ida_bytes.del_items(to_unset, 0, 1, None)
        idc.set_name(driver_globals, "WdfDriverGlobals", flags=idc.SN_NOCHECK|idc.SN_NON_WEAK)

    ok = ida_typeinf.apply_cdecl(None, driver_globals, "PWDF_DRIVER_GLOBALS;", ida_typeinf.TINFO_DEFINITE)
    if not ok:
        idaapi.warning("Failed to apply PWDF_DRIVERGLOBALS type")
        return False

    return True


def apply_wdffunctions_stroffs(tid, reg, ea):
    func = ida_funcs.get_func(ea)
    for ea in idautils.Heads(ea, func.end_ea):
        insn = idautils.DecodeInstruction(ea)
        for op in insn.ops:
            # This is a simple heuristic, we want an instruction of the for
            # mov reg, [reg + offset], so the instruction must have either
            # an operand of type phrase or displacement
            if op.type in [idaapi.o_phrase, idaapi.o_displ] and op.reg == reg:
                idaapi.op_stroff(insn, 1, tid, 1, 0)
                # For now, we stop at the first one in case the register changes
                # We do not want to mistype something
                # TODO: check if register changes and stop then?
                return


def apply_function_xrefs(wdf_functions_ea, wdffunctions_tid):
    tid = idaapi.tid_array(1)
    tid[0] = wdffunctions_tid
    xrefs = idautils.XrefsTo(wdf_functions_ea)
    for xref in xrefs:
        frm = xref.frm
        insn = idautils.DecodeInstruction(frm)
        if insn.Op1.type == idaapi.o_reg:
            # We want loading instruction, to the first operand
            # ought to be a register
            reg = insn.Op1.reg
            # tid.cast because op_stroff used in this function
            # wants a pointer
            apply_wdffunctions_stroffs(tid.cast(), reg, frm)


def apply_wdf_functions() -> bool:
    sid_found = False

    log("Applying WDF functions", level=LOG_INFO)

    # Since ida 8.4, the _WDF_BIND_INFO structure is not imported automatically so we have to import it manually
    idc.import_type(-1, "_WDF_BIND_INFO")
    tid = idc.import_type(-1, "WDFFUNCTIONS")
    for idx, sid, name in idautils.Structs():

        if "_WDF_BIND_INFO" in name:
            tif = ida_typeinf.tinfo_t()
            sid_found = tif.get_type_by_tid(sid)
            xrefs = idautils.XrefsTo(sid)

            if xrefs is []:
                log(
                    "Failed to find xrefs to BIND_INFO sid",
                    level=LOG_ERROR,
                )
                idaapi.warning("Failed to find xrefs to BIND_INFO sid")
                return False

            # Find the offset of FuncTable
            members = idautils.StructMembers(sid)
            for soff, member_name, size in members:
                if member_name == "FuncTable":
                    offset = soff
                    break

            log(f"Found offset of FuncTable at 0x{offset:x}", level=LOG_INFO)

            for xref in xrefs:
                log(f"Found xref: 0x{xref.to:x} 0x{xref.frm:x}", level=LOG_INFO)
                ptr = idaapi.get_qword(xref.frm + offset)

                log(f"Found WdfFunctions at 0x{ptr:x}", level=LOG_INFO)

                ok = idc.set_name(ptr, "WdfFunctions", flags=idc.SN_NOCHECK|idc.SN_NON_WEAK)
                if not ok:
                    # We need to unset a type because it seems to be wrong...
                    to_unset = ida_bytes.prev_head(ptr, 0)
                    ida_bytes.del_items(to_unset, 0, 1, None)
                    idc.set_name(ptr, "WdfFunctions", flags=idc.SN_NOCHECK|idc.SN_NON_WEAK)

                ok = ida_typeinf.apply_cdecl(None, ptr, "WDFFUNCTIONS *;", ida_typeinf.TINFO_DEFINITE)
                if not ok:
                    idaapi.warning("Failed to apply WDFFUNCTIONS * type")
                    # Continue because there might be other references, even though
                    # this would be surprising
                    continue
                apply_function_xrefs(ptr, tid)

    if not sid_found:
        log("Failed to find BIND_INFO tinfo", level=LOG_ERROR)
        idaapi.warning("Failed to find BIND_INFO tinfo")
        return False

    return True


def apply_wdf() -> bool:
    """
    Find the _WDF_BIND_INFO structure and set the WDFFUNCTIONS * type
    to replace all offsets with the proper WDF function and propagate the
    argument types.
    """

    # We need to do it again here for some weird IDA reason...
    if ida_idp.get_idp_name() == "arm":
        log("Manually setting ARM64 IDA pointer size to 64")
        ida_ida.inf_set_cc_cm(ida_typeinf.CM_N64)

    ok = apply_driver_globals()
    if ok:
        apply_wdf_functions()

    return True


def find_wdf_version_via_str() -> str:
    """
    Tries to locate the customary utf-16le string 'KmdfLibrary'
    in the global WDF_bind_info structure and getting the
    next two dwords, which will be the major and the minor.
    """

    # XXX there's a bug here where ida fails to handle utf-16le encoding type
    # until after initial idb load (it will work if just running script again...)
    ea = ida_bytes.find_string("KmdfLibrary", 0, 0xffffffffffffffff, None, "utf-16le")
    if ea == idaapi.BADADDR:
        return None, None

    xrefs = list(idautils.XrefsTo(ea))
    if xrefs is []:
        return None, None

    for xref in xrefs:
        bind_info = xref.frm

        if not is_ea_wdf_bind_info(xref.frm):
            # If the address is untyped, the xref will be to
            # the Component member of the WDF_BIND_INFO structure.
            bind_info -= 8 if idaapi.inf_is_64bit() else 4

        major, minor = get_wdf_version_from_bind_info(bind_info)
        if major is None or minor is None:
            continue

        return f"{major}-{minor}", bind_info
    
    return None, None


def is_ea_wdf_bind_info(ea) -> bool:
    """
    Check if the given address already has the _WDF_BIND_INFO type applied.
    Returns True if the address is already typed as _WDF_BIND_INFO, False otherwise.
    """
    tinfo = ida_typeinf.tinfo_t()
    if not idaapi.get_tinfo(tinfo, ea):
        return False

    type_name = tinfo.get_type_name()
    if type_name is None:
        return False

    return type_name in ("_WDF_BIND_INFO", "WDF_BIND_INFO")


def get_version_from_call(frm) -> str:
    """
    Receives an adress containing a call to WdfVersinoBind
    and tries to get the third argument to locate the
    WDF_BIND_INFO structure and get the version via
    its offset.
    """
    args_addrs = idaapi.get_arg_addrs(frm)

    if args_addrs == None or len(args_addrs) != 4:
        return None, None

    for xref in idautils.XrefsFrom(args_addrs[2]):
        if xref.type == idaapi.ida_xref.fl_F:  # Fallthrough is irrelevant
            continue

        bind_info = xref.to
        break

    if bind_info is None:
        return None, None
    
    major, minor = get_wdf_version_from_bind_info(bind_info)

    return f"{major}-{minor}", bind_info


def find_wdf_version_via_version_bind() -> str:
    """
    Tries to locate a call to WdfVersionBind to get the
    global structure WDF_BIND_INFO (third argument) and
    get the version via the proper offset.
    """
    names = idautils.Names()

    version_bind_ea = None
    for (ea, name) in names:
        if "WdfVersionBind" in name and "Class" not in name:
            version_bind_ea = ea
            break

    if version_bind_ea is None:
        return None, None

    ok = ida_typeinf.apply_cdecl(
        None,
        version_bind_ea,
        "int WdfVersionBind(int, int, int, int);",  # Set type to allow argument recuperation
        ida_typeinf.TINFO_DEFINITE
    )
    if not ok:
        idaapi.warning("Could not change WdfVersionBind type to get its arguments")
        return None, None

    idaapi.auto_wait()  # Wait for the type propagation
    version = None

    for xref in idautils.XrefsTo(version_bind_ea):
        frm = xref.frm
        version, bind_info = get_version_from_call(frm)
        if version is not None:
            break

    idc.SetType(version_bind_ea, "")  # Remove our fake type
    return version, bind_info


def get_member_offset(struc_name, member):
    """
    Return offset of `member` inside struct `struc_name` (or None).
    Accepts either the tag name `_WDF_BIND_INFO` or the typedef `WDF_BIND_INFO`.
    """
    sid = idc.get_struc_id(struc_name)
    if sid == idc.BADADDR:
        # try the typedef form if the tag wasn't found (or vice-versa)
        alt = struc_name[1:] if struc_name.startswith(
            '_') else f'_{struc_name}'
        sid = idc.get_struc_id(alt)
        if sid == idc.BADADDR:
            return None

    return idc.get_member_offset(sid, member)


def get_wdf_version_from_bind_info(bind_info_ea):
    ptr_size = 8 if idaapi.inf_is_64bit() else 4

    offset = get_member_offset("_WDF_BIND_INFO", "Version")
    if offset is None:
        offset = ptr_size * 2

    major_offset = get_member_offset("_WDF_VERSION", "Major")
    if major_offset is None:
        major_offset = 0

    minor_offset = get_member_offset("_WDF_VERSION", "Minor")
    if minor_offset is None:
        minor_offset = 4

    return idaapi.get_dword(bind_info_ea + offset + major_offset), idaapi.get_dword(bind_info_ea + offset + minor_offset)


def find_wdf_version():
    """
    Tries to find the WDF version used via two ways.

    First, locate a WdfVersionBind call and use the
    WDF_BIND_INFO global to get it via its offset.

    Second, if the first failed, find the customary string
    'KmdfLibrary' also located in the WDF_BIND_INFO global
    and find the version via the proper offset.
    """
    version, bind_info = find_wdf_version_via_version_bind()

    if version is None:
        version, bind_info = find_wdf_version_via_str()

    return version, bind_info


def load_wdf() -> bool:
    """
    Find the version of WDF and load the associated .til if it exists.
    """

    if ida_idp.get_idp_name() == "arm":
        log("Manually setting ARM64 IDA pointer size to 64")
        ida_ida.inf_set_cc_cm(ida_typeinf.CM_N64)

    wdf_version, bind_info_ea = find_wdf_version()
    if wdf_version is None:
        log("Could not find WDF version. Is this a WDF driver?", level=LOG_INFO)
        return False

    if idaapi.inf_is_64bit():
        til_path = f"wdf64-{wdf_version}.til"
    else:
        til_path = f"wdf-{wdf_version}.til"

    ok = ida_typeinf.add_til(til_path, ida_typeinf.ADDTIL_DEFAULT)
    if ok != ida_typeinf.ADDTIL_OK:
        log("Failed to load WDF til", level=LOG_ERROR)
        return False

    # We need to wait for IDA to parse the prototype of WdfBindVersion and apply
    # the WDF_BIND_INFO struct type.
    idaapi.auto_wait()

    ok = idc.set_name(bind_info_ea, "BindInfo", flags=idc.SN_NOCHECK|idc.SN_NON_WEAK)
    if not ok:
        # We need to unset a type because it seems to be wrong...
        idaapi.warning("Failed to set name to BindInfo")
        to_unset = ida_bytes.prev_head(bind_info_ea, 0)
        ida_bytes.del_items(to_unset, 0, 1, None)
        idc.set_name(bind_info_ea, "BindInfo", flags=idc.SN_NOCHECK|idc.SN_NON_WEAK)

    # For some reason, false is returned even when the type is applied
    ida_typeinf.apply_cdecl(None, bind_info_ea, "struct _WDF_BIND_INFO;", ida_typeinf.TINFO_DEFINITE)
    if not is_ea_wdf_bind_info(bind_info_ea):
        idaapi.warning(f"Failed to apply WDF_BIND_INFO type (0x{bind_info_ea:x})")
        return False
    # Set bind info type in force to be sure the plugin will work

    log("WDF til successfully loaded", level=LOG_INFO)
    return True
