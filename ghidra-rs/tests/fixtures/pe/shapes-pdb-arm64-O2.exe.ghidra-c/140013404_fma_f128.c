
undefined1 fma_f128(longdouble *param_1,longdouble *param_2,longdouble *param_3,longdouble *param_4)

{
  uint uVar1;
  bool bVar2;
  undefined1 uVar3;
  byte bVar4;
  compiler_rt_comparef_Order cVar5;
  int iVar6;
  longdouble *plVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_x4;
  undefined8 *in_x5;
  uint uVar10;
  int iVar11;
  ulonglong uVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar15;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar16;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar17;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar18;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar19;
  ulong64 local_110;
  ulong64 uStack_108;
  int local_fc;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_f8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_f0;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_e8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_e0;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_d8;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcStack_d0;
  ulong64 local_c8;
  ulong64 uStack_c0;
  longdouble local_b8;
  int local_a8 [4];
  compiler_rt_f128__struct_0_Abi__struct_1 local_98;
  undefined8 local_88;
  undefined8 uStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  
  if (((((ulonglong)param_3 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) ||
     (((ulonglong)in_x4 & 0x7fff000000000000) == 0x7fff000000000000)) {
LAB_140013544:
    cVar17 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)param_2,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
LAB_14001355c:
    cVar17 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
LAB_140013560:
    uVar3 = (undefined1)cVar17.lo;
    *param_1 = (longdouble)cVar17;
  }
  else {
    pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)in_x5[1];
    if ((((ulonglong)pcVar15 ^ 0xffffffffffffffff) & 0x7fff000000000000) == 0) {
      uStack_80 = in_x5[1];
      local_88 = *in_x5;
      plVar7 = param_1;
    }
    else {
      cVar5 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)param_2,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
      if ((cVar5 == eq) ||
         (cVar5 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)param_4,in_x4), cVar5 == eq))
      goto LAB_140013544;
      pcVar16 = (compiler_rt_f128__struct_0_Abi__struct_1 *)*in_x5;
      cVar5 = __cmptf2(pcVar16,pcVar15);
      if (cVar5 == eq) {
        cVar17 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)param_2,
                          (compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
        goto LAB_140013560;
      }
      uVar10 = (ushort)((ulonglong)param_3 >> 0x30) & 0x7fff;
      if (uVar10 == 0x7fff) {
        iVar6 = 0;
        pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        if (param_2 != (longdouble *)0x0 || ((ulonglong)param_3 & 0xffffffffffff) != 0) {
          pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)param_2;
        }
      }
      else if (((ulonglong)param_3 & 0x7fff000000000000) == 0) {
        if (param_2 == (longdouble *)0x0 && ((ulonglong)param_3 & 0xffffffffffff) == 0) {
          iVar6 = 0;
          pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        }
        else {
          uVar12 = (ulonglong)param_2 >> 0x30 | (longlong)param_3 << 0x10;
          uVar10 = (uint)LZCOUNT(uVar12);
          if (uVar12 == 0) {
            uVar10 = (int)LZCOUNT((longlong)param_2 << 0x10) + 0x40;
          }
          uVar1 = uVar10 + 1;
          pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((longlong)param_2 << ((ulonglong)uVar1 & 0x3f));
          bVar2 = (uVar1 & 0x40) == 0;
          pcVar9 = pcVar13;
          if (bVar2) {
            pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                     ((longlong)param_3 << ((ulonglong)uVar1 & 0x3f) |
                     ((ulonglong)param_2 >> 1) >> ((ulonglong)~uVar1 & 0x3f));
          }
          pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          if (bVar2) {
            pcVar8 = pcVar13;
          }
          if (0x6e < (uVar10 & 0x7f)) {
            pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
            pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          }
          iVar6 = -0x3ffe - uVar10;
          param_3 = (longdouble *)
                    ((ulonglong)param_3 & 0x8000000000000000 | (ulonglong)pcVar9 & 0xffffffffffff |
                    0x3ffe000000000000);
        }
      }
      else {
        iVar6 = uVar10 - 0x3ffe;
        param_3 = (longdouble *)((ulonglong)param_3 & 0x8000ffffffffffff | 0x3ffe000000000000);
        pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)param_2;
      }
      uVar10 = (ushort)((ulonglong)in_x4 >> 0x30) & 0x7fff;
      if (uVar10 == 0x7fff) {
        local_fc = 0;
        pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        if (param_4 != (longdouble *)0x0 || ((ulonglong)in_x4 & 0xffffffffffff) != 0) {
          pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)param_4;
        }
      }
      else if (((ulonglong)in_x4 & 0x7fff000000000000) == 0) {
        if (param_4 == (longdouble *)0x0 && ((ulonglong)in_x4 & 0xffffffffffff) == 0) {
          local_fc = 0;
          pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        }
        else {
          uVar12 = (ulonglong)param_4 >> 0x30 | (longlong)in_x4 << 0x10;
          uVar10 = (uint)LZCOUNT(uVar12);
          if (uVar12 == 0) {
            uVar10 = (int)LZCOUNT((longlong)param_4 << 0x10) + 0x40;
          }
          uVar1 = uVar10 + 1;
          pcVar14 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((longlong)param_4 << ((ulonglong)uVar1 & 0x3f));
          bVar2 = (uVar1 & 0x40) == 0;
          pcVar13 = pcVar14;
          if (bVar2) {
            pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                      ((longlong)in_x4 << ((ulonglong)uVar1 & 0x3f) |
                      ((ulonglong)param_4 >> 1) >> ((ulonglong)~uVar1 & 0x3f));
          }
          pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          if (bVar2) {
            pcVar9 = pcVar14;
          }
          if (0x6e < (uVar10 & 0x7f)) {
            pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
            pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          }
          local_fc = -0x3ffe - uVar10;
          in_x4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                  ((ulonglong)in_x4 & 0x8000000000000000 | (ulonglong)pcVar13 & 0xffffffffffff |
                  0x3ffe000000000000);
        }
      }
      else {
        local_fc = uVar10 - 0x3ffe;
        in_x4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                ((ulonglong)in_x4 & 0x8000ffffffffffff | 0x3ffe000000000000);
        pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)param_4;
      }
      uVar10 = (ushort)((ulonglong)pcVar15 >> 0x30) & 0x7fff;
      if (uVar10 == 0x7fff) {
        pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
        if (pcVar16 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
            ((ulonglong)pcVar15 & 0xffffffffffff) != 0) {
          pcVar13 = pcVar16;
        }
        iVar11 = local_fc + iVar6;
        pcVar16 = pcVar13;
joined_r0x000140013748:
        if (0xe2 < iVar11) goto LAB_1400137ac;
LAB_140013774:
        local_e8 = pcVar16;
        pcStack_e0 = pcVar15;
        ldexp__func_45((longdouble *)&local_d8,(longdouble *)&local_e8,-iVar11);
        local_f8 = local_d8;
        pcStack_f0 = pcStack_d0;
      }
      else {
        if (((ulonglong)pcVar15 & 0x7fff000000000000) == 0) {
          if (pcVar16 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
              ((ulonglong)pcVar15 & 0xffffffffffff) != 0) {
            uVar12 = (ulonglong)pcVar16 >> 0x30 | (longlong)pcVar15 << 0x10;
            uVar10 = (uint)LZCOUNT(uVar12);
            if (uVar12 == 0) {
              uVar10 = (int)LZCOUNT((longlong)pcVar16 << 0x10) + 0x40;
            }
            uVar1 = uVar10 + 1;
            pcVar14 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                      ((longlong)pcVar16 << ((ulonglong)uVar1 & 0x3f));
            bVar2 = (uVar1 & 0x40) == 0;
            pcVar13 = pcVar14;
            if (bVar2) {
              pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                        ((longlong)pcVar15 << ((ulonglong)uVar1 & 0x3f) |
                        ((ulonglong)pcVar16 >> 1) >> ((ulonglong)~uVar1 & 0x3f));
            }
            pcVar16 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
            if (bVar2) {
              pcVar16 = pcVar14;
            }
            if (0x6e < (uVar10 & 0x7f)) {
              pcVar13 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
              pcVar16 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
            }
            pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                      ((ulonglong)pcVar15 & 0x8000000000000000 | (ulonglong)pcVar13 & 0xffffffffffff
                      | 0x3ffe000000000000);
            iVar11 = (local_fc + iVar6) - (-0x3ffe - uVar10);
            goto joined_r0x000140013748;
          }
          pcVar16 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          iVar11 = local_fc + iVar6;
        }
        else {
          pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((ulonglong)pcVar15 & 0x8000ffffffffffff | 0x3ffe000000000000);
          iVar11 = (local_fc + iVar6) - (uVar10 - 0x3ffe);
        }
        if (iVar11 < 0xe3) goto LAB_140013774;
LAB_1400137ac:
        pcStack_f0 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                     ((ulonglong)pcVar15 & 0x8000000000000000 | 0x1000000000000);
        local_f8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      }
      local_fc = local_fc + iVar6;
      __multf3(pcVar8,(compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
      cVar17 = __subtf3(pcVar8,(compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
      cVar17 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
      cVar18 = __subtf3(pcVar8,(compiler_rt_f128__struct_0_Abi__struct_1 *)param_3);
      __multf3(pcVar9,in_x4);
      cVar19 = __subtf3(pcVar9,in_x4);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
      __subtf3(pcVar9,in_x4);
      cVar19 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
      cVar17 = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar18.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar18.hi);
      __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
      cVar17 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
      pcVar8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi;
      pcVar15 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo;
      cVar17 = __subtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar19.hi);
      cVar17 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
      __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar18.lo,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar18.hi);
      cVar18 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
      cVar17 = __addtf3(pcVar15,pcVar8);
      pcVar9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi;
      pcVar16 = (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo;
      __subtf3(pcVar16,pcVar9);
      __subtf3(pcVar16,pcVar9);
      cVar17 = __subtf3(pcVar15,pcVar8);
      __subtf3(local_f8,pcStack_f0);
      cVar17 = __addtf3((compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.lo,
                        (compiler_rt_f128__struct_0_Abi__struct_1 *)cVar17.hi);
      cVar5 = __cmptf2(pcVar16,pcVar9);
      if (cVar5 == eq) {
        cVar17 = __addtf3(pcVar15,pcVar8);
        local_110 = cVar18.lo;
        uStack_108 = cVar18.hi;
        local_c8 = local_110;
        uStack_c0 = uStack_108;
        ldexp__func_45(&local_b8,(longdouble *)&local_c8,local_fc);
        goto LAB_14001355c;
      }
      add_adjusted128((longdouble *)local_a8,(longdouble *)cVar17.lo,(longdouble *)cVar17.hi);
      iVar6 = ilogb__func_44((longdouble *)pcVar16);
      if (iVar6 + local_fc < -0x3ffe) {
        bVar4 = add_and_denorm128((longdouble *)&local_78,(longdouble *)pcVar16,(longdouble *)pcVar9
                                  ,local_a8[0]);
        plVar7 = (longdouble *)(ulonglong)bVar4;
        local_88 = local_78;
        uStack_80 = uStack_70;
      }
      else {
        local_98 = __addtf3(pcVar16,pcVar9);
        bVar4 = ldexp__func_45((longdouble *)&local_88,(longdouble *)&local_98,local_fc);
        plVar7 = (longdouble *)(ulonglong)bVar4;
      }
    }
    uVar3 = SUB81(plVar7,0);
    *(undefined8 *)((longlong)param_1 + 8) = uStack_80;
    *(undefined8 *)param_1 = local_88;
  }
  return uVar3;
}

