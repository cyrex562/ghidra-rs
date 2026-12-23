
<unnamed_tag_000014E0> __cdecl
__gxx_personality_imp
          (int param_1,<unnamed_tag_000015F9> param_2,ulong64 param_3,_Unwind_Exception *param_4,
          _Unwind_Context *param_5)

{
  byte bVar1;
  byte bVar2;
  _Unwind_Exception *p_Var3;
  char cVar4;
  bool bVar5;
  uchar *puVar6;
  ulong64 uVar7;
  byte *pbVar8;
  ulong64 uVar9;
  ulonglong uVar10;
  longlong *plVar11;
  byte bVar12;
  uint uVar13;
  byte bVar14;
  byte *pbVar15;
  _Unwind_Exception *p_Var16;
  ulong64 uVar17;
  ulonglong uVar18;
  ulonglong uVar19;
  byte *pbVar20;
  byte *local_98;
  undefined8 local_90;
  _Unwind_Exception *local_88;
  byte *local_80;
  _Unwind_Exception *local_78;
  byte *local_70;
  ulonglong local_68;
  ulonglong local_60;
  <unnamed_tag_000015F9> local_54;
  ulong64 local_50;
  _Unwind_Exception *local_48;
  
  if ((param_4 == (_Unwind_Exception *)0x0 || param_1 != 1) || param_5 == (_Unwind_Context *)0x0) {
    return _URC_FATAL_PHASE1_ERROR;
  }
  if (param_2 == (_UA_HANDLER_FRAME|_UA_CLEANUP_PHASE) &&
      (param_3 & 0xffffffffffffff00) == 0x434c4e47432b2b00) {
    uVar17 = (ulong64)*(int *)((longlong)param_4[-1].private_ + 0xc);
    uVar7 = param_4[-1].private_[4];
    _Unwind_SetGR(param_5,0,(ulong64)param_4);
    _Unwind_SetGR(param_5,1,uVar17);
    _Unwind_SetIP(param_5,uVar7);
    goto joined_r0x000140005d07;
  }
  if ((param_2 & _UA_SEARCH_PHASE) != 0) {
    if ((param_2 & (_UA_FORCE_UNWIND|_UA_HANDLER_FRAME|_UA_CLEANUP_PHASE)) != 0) {
      return _URC_FATAL_PHASE1_ERROR;
    }
LAB_140005857:
    puVar6 = (uchar *)_Unwind_GetLanguageSpecificData(param_5);
    if (puVar6 == (uchar *)0x0) {
      return _URC_CONTINUE_UNWIND;
    }
    local_68 = 0x434c4e47432b2b00;
    local_60 = param_3 & 0xffffffffffffff00;
    uVar7 = _Unwind_GetIP(param_5);
    uVar17 = _Unwind_GetRegionStart(param_5);
    local_70 = puVar6 + 1;
    if (*puVar6 == 0xff) {
      local_50 = uVar17;
    }
    else {
      local_50 = readEncodedPointer(&local_70,*puVar6,0);
    }
    pbVar8 = local_70 + 1;
    bVar1 = *local_70;
    if (bVar1 == 0xff) {
      pbVar20 = (byte *)0x0;
    }
    else {
      bVar12 = 0;
      uVar19 = 0;
      do {
        bVar14 = *pbVar8;
        pbVar8 = pbVar8 + 1;
        uVar19 = uVar19 | (ulonglong)(bVar14 & 0x7f) << (bVar12 & 0x3f);
        bVar12 = bVar12 + 7;
      } while ((char)bVar14 < '\0');
      pbVar20 = pbVar8 + uVar19;
    }
    uVar19 = uVar7 + ~uVar17;
    pbVar15 = pbVar8 + 1;
    bVar12 = *pbVar8;
    bVar14 = 0;
    local_90 = 0;
    do {
      bVar2 = *pbVar15;
      pbVar15 = pbVar15 + 1;
      local_90 = local_90 | (ulonglong)(bVar2 & 0x7f) << (bVar14 & 0x3f);
      bVar14 = bVar14 + 7;
    } while ((char)bVar2 < '\0');
    local_90 = local_90 & 0xffffffff;
    local_80 = pbVar15 + local_90;
    local_98 = pbVar15;
    local_70 = pbVar15;
    local_54 = param_2;
    local_48 = param_4;
    do {
      if (local_80 <= local_98) break;
      uVar17 = readEncodedPointer(&local_98,bVar12,0);
      uVar9 = readEncodedPointer(&local_98,bVar12,0);
      uVar7 = readEncodedPointer(&local_98,bVar12,0);
      bVar14 = 0;
      uVar10 = 0;
      do {
        bVar2 = *local_98;
        local_98 = local_98 + 1;
        uVar10 = uVar10 | (ulonglong)(bVar2 & 0x7f) << (bVar14 & 0x3f);
        bVar14 = bVar14 + 7;
      } while ((char)bVar2 < '\0');
      if ((uVar17 <= uVar19) && (uVar19 < uVar9 + uVar17)) {
        if (uVar7 == 0) {
          return _URC_CONTINUE_UNWIND;
        }
        uVar7 = uVar7 + local_50;
        if (uVar10 != 0) {
          uVar13 = (ushort)bVar1 & 0xf;
          local_80 = (byte *)(ulonglong)uVar13;
          pbVar15 = pbVar15 + local_90 + uVar10 + -1;
          local_78 = local_48 + 1;
          local_90 = CONCAT44(local_90._4_4_,0x1c1d >> (sbyte)uVar13) ^ 1;
          local_50 = uVar7;
          bVar12 = 0;
          goto LAB_140005a50;
        }
        if ((local_54 & _UA_SEARCH_PHASE) != 0) {
          return _URC_CONTINUE_UNWIND;
        }
        uVar17 = 0;
        goto LAB_140005cc6;
      }
    } while (uVar17 <= uVar19);
LAB_140005d4e:
    __cxa_begin_catch(local_48);
    if (local_60 == local_68) {
                    /* WARNING: Subroutine does not return */
      std::__terminate((_func___cdecl_void *)local_48[-1].exception_cleanup);
    }
                    /* WARNING: Subroutine does not return */
    std::terminate();
  }
  if ((param_2 & _UA_CLEANUP_PHASE) == 0) {
    return _URC_FATAL_PHASE1_ERROR;
  }
  if ((~param_2 & 0xc) != 0) goto LAB_140005857;
  uVar7 = 0;
  uVar17 = 0;
  goto LAB_140005cd4;
LAB_140005a50:
  uVar19 = 0;
  uVar10 = 0;
  pbVar8 = pbVar15;
  do {
    bVar14 = *pbVar8;
    pbVar8 = pbVar8 + 1;
    uVar10 = uVar10 | (ulonglong)(bVar14 & 0x7f) << ((byte)uVar19 & 0x3f);
    uVar19 = uVar19 + 7;
  } while ((char)bVar14 < '\0');
  uVar18 = -1L << ((byte)uVar19 & 0x3f);
  if (0x3f < uVar19) {
    uVar18 = 0;
  }
  if (bVar14 < 0x40) {
    uVar18 = 0;
  }
  uVar17 = uVar10 | uVar18;
  if ((longlong)uVar17 < 1) {
    bVar14 = uVar17 == 0 | bVar12;
    if (((local_54 & _UA_FORCE_UNWIND) == 0) && (uVar17 != 0)) {
      uVar7 = __cxxabiv1::__getExceptionClass(local_48);
      p_Var3 = local_48;
      if (local_60 != 0x434c4e47432b2b00) {
        if (uVar7 != 0x434c4e47432b2b01) goto LAB_140005cb8;
        p_Var16 = (_Unwind_Exception *)local_48[-2].private_[3];
        goto LAB_140005cbc;
      }
      p_Var16 = local_78;
      if (uVar7 == 0x434c4e47432b2b01) {
        p_Var16 = (_Unwind_Exception *)local_48[-2].private_[3];
      }
      if ((p_Var16 == (_Unwind_Exception *)0x0) ||
         ((__shim_type_info_conflict *)local_48[-2].private_[4] == (__shim_type_info_conflict *)0x0)
         ) {
        __cxa_begin_catch(local_48);
                    /* WARNING: Subroutine does not return */
        std::__terminate((_func___cdecl_void *)p_Var3[-1].exception_cleanup);
      }
      bVar5 = exception_spec_can_catch
                        (uVar17,pbVar20,bVar1,(__shim_type_info_conflict *)local_48[-2].private_[4],
                         p_Var16,local_48,0);
      uVar7 = local_50;
      bVar14 = bVar12;
      if (bVar5) goto LAB_140005cc0;
    }
  }
  else {
    if (((pbVar20 == (byte *)0x0) || (0xc < (byte)local_80)) || ((local_90 & 1) != 0))
    goto LAB_140005d4e;
    local_88 = (_Unwind_Exception *)
               (pbVar20 + *(longlong *)(&DAT_140056ba0 + (longlong)local_80 * 8) * uVar17);
    plVar11 = (longlong *)readEncodedPointer((uchar **)&local_88,bVar1,0);
    p_Var3 = local_48;
    if (plVar11 == (longlong *)0x0) {
      uVar7 = __cxxabiv1::__getExceptionClass(local_48);
      if (uVar7 == 0x434c4e47432b2b01) {
        p_Var16 = (_Unwind_Exception *)p_Var3[-2].private_[3];
      }
      else {
LAB_140005cb8:
        p_Var16 = local_78;
      }
LAB_140005cbc:
      uVar7 = local_50;
      goto LAB_140005cc0;
    }
    if (local_60 == 0x434c4e47432b2b00) {
      uVar7 = __cxxabiv1::__getExceptionClass(local_48);
      p_Var3 = local_48;
      local_88 = local_78;
      if (uVar7 == 0x434c4e47432b2b01) {
        local_88 = (_Unwind_Exception *)local_48[-2].private_[3];
      }
      if ((local_88 == (_Unwind_Exception *)0x0) || (local_48[-2].private_[4] == 0)) {
        __cxa_begin_catch(local_48);
                    /* WARNING: Subroutine does not return */
        std::__terminate((_func___cdecl_void *)p_Var3[-1].exception_cleanup);
      }
      cVar4 = (**(code **)(*plVar11 + 0x20))(plVar11,local_48[-2].private_[4],&local_88);
      if (cVar4 != '\0') {
        p_Var16 = local_88;
        goto LAB_140005cbc;
      }
    }
    uVar7 = local_50;
    bVar14 = bVar12;
  }
  uVar10 = 0;
  uVar19 = 0;
  pbVar15 = pbVar8;
  do {
    bVar12 = *pbVar15;
    pbVar15 = pbVar15 + 1;
    uVar19 = uVar19 | (ulonglong)(bVar12 & 0x7f) << ((byte)uVar10 & 0x3f);
    uVar10 = uVar10 + 7;
  } while ((char)bVar12 < '\0');
  uVar18 = -1L << ((byte)uVar10 & 0x3f);
  if (0x3f < uVar10) {
    uVar18 = 0;
  }
  if (bVar12 < 0x40) {
    uVar18 = 0;
  }
  if ((uVar19 | uVar18) == 0) goto LAB_140005c66;
  pbVar15 = pbVar8 + (uVar19 | uVar18);
  bVar12 = bVar14;
  goto LAB_140005a50;
LAB_140005c66:
  pbVar15 = (byte *)0x0;
  uVar17 = 0;
  p_Var16 = (_Unwind_Exception *)0x0;
  if (((byte)((local_54 & _UA_CLEANUP_PHASE) >> 1) & bVar14) == 0) {
    return _URC_CONTINUE_UNWIND;
  }
LAB_140005cc0:
  if ((local_54 & _UA_SEARCH_PHASE) != 0) {
    if (local_60 == local_68) {
      *(int *)((longlong)local_48[-1].private_ + 0xc) = (int)uVar17;
      local_48[-1].private_[2] = (ulong64)pbVar15;
      local_48[-1].private_[3] = (ulong64)puVar6;
      local_48[-1].private_[4] = uVar7;
      local_48[-1].private_[5] = (ulong64)p_Var16;
      return _URC_HANDLER_FOUND;
    }
    return _URC_HANDLER_FOUND;
  }
LAB_140005cc6:
  param_4 = local_48;
LAB_140005cd4:
  _Unwind_SetGR(param_5,0,(ulong64)param_4);
  _Unwind_SetGR(param_5,1,uVar17);
  _Unwind_SetIP(param_5,uVar7);
joined_r0x000140005d07:
  if ((longlong)uVar17 < 0) {
    param_4[-1].private_[4] = 0;
  }
  return _URC_INSTALL_CONTEXT;
}

