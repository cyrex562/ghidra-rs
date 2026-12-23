
compiler_rt_f80__struct_2_Abi
__mulxf3(compiler_rt_f80__struct_2_Abi *param_1,compiler_rt_f80__struct_2_Abi *param_2)

{
  uint uVar1;
  ushort uVar2;
  ulonglong in_x2;
  uint in_w3;
  unkuint10 *pVar3;
  ulonglong uVar4;
  ushort uVar5;
  int iVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  compiler_rt_f80__struct_2_Abi cVar13;
  ulonglong local_20;
  ushort local_18;
  
  pVar3 = (unkuint10 *)&local_20;
  uVar2 = (ushort)in_w3 ^ (ushort)param_2;
  uVar7 = (uint)param_2 & 0x7fff;
  if ((0x8001 < (uVar7 - 0x7fff & 0xffff)) && (0x8001 < ((in_w3 & 0x7fff) - 0x7fff & 0xffff))) {
    iVar6 = 0;
LAB_14001aabc:
    uVar8 = ((ulonglong)param_1 & 0xffffffff) * (in_x2 & 0xffffffff);
    uVar9 = in_x2 >> 0x20 | 0x80000000;
    uVar10 = uVar9 * ((ulonglong)param_1 & 0xffffffff);
    uVar11 = (ulonglong)param_1 >> 0x20 | 0x80000000;
    uVar12 = uVar11 * (in_x2 & 0xffffffff);
    uVar4 = (uVar8 >> 0x20) + (uVar10 & 0xffffffff) + (uVar12 & 0xffffffff);
    uVar9 = (uVar10 >> 0x20) + uVar11 * uVar9 + (uVar12 >> 0x20) + (uVar4 >> 0x20);
    iVar6 = ((in_w3 & 0x7fff) + uVar7 + iVar6) - (int)((longlong)uVar9 >> 0x3f);
    uVar7 = iVar6 - 0x3fff;
    uVar10 = (uVar4 & 0xffffffff) >> 0x1f | uVar9 * 2;
    if (0x7fffffffffffffff < uVar9) {
      uVar10 = uVar9;
    }
    if ((int)uVar7 < 0x7fff) {
      uVar11 = (ulonglong)(iVar6 - 0x4000);
      uVar4 = (uVar8 & 0xffffffff | uVar4 << 0x20) << (~uVar9 >> 0x3f);
      if ((int)uVar7 < 1) {
        uVar1 = 1 - uVar7;
        if (0x3f < uVar1) {
LAB_14001ab98:
          local_20 = 0;
          local_18 = uVar2 & 0x8000;
          pVar3 = (unkuint10 *)&local_20;
          goto LAB_14001aca0;
        }
        uVar9 = uVar10 << (uVar11 & 0x3f);
        uVar7 = 0;
        uVar10 = uVar10 >> ((ulonglong)uVar1 & 0x3f) | 0x8000000000000000;
        uVar4 = uVar9 | uVar4 >> ((ulonglong)uVar1 & 0x3f) |
                (ulonglong)(uVar4 << (uVar11 & 0x3f) != 0);
      }
      uVar9 = uVar10 + (0x8000000000000000 < uVar4);
      uVar8 = (ulonglong)((uint)(uVar4 == 0x8000000000000000) & (uint)uVar9);
      if (CARRY8(uVar10,(ulonglong)(0x8000000000000000 < uVar4))) {
        uVar7 = uVar7 + 1;
      }
      uVar4 = uVar8 + uVar9;
      if (CARRY8(uVar8,uVar9)) {
        uVar7 = uVar7 + 1;
      }
      uVar5 = 0;
      local_20 = uVar4 & 0x7fffffffffffffff;
      if ((uVar7 & 0xffff) != 0) {
        uVar5 = (ushort)uVar7;
        local_20 = uVar4 | 0x8000000000000000;
      }
      local_18 = uVar5 | uVar2 & 0x8000;
      pVar3 = (unkuint10 *)&local_20;
      goto LAB_14001aca0;
    }
    goto LAB_14001ab2c;
  }
  uVar4 = (ulonglong)((uint)param_2 & 0x7fff);
  if (0x7fff < uVar4 ||
      CARRY8(uVar4 - 0x8000,
             (ulonglong)((compiler_rt_f80__struct_2_Abi *)0x8000000000000000 < param_1))) {
    local_20 = (ulonglong)param_1 | 0x4000000000000000;
    local_18 = (ushort)param_2;
    pVar3 = (unkuint10 *)&local_20;
    goto LAB_14001aca0;
  }
  uVar9 = (ulonglong)(in_w3 & 0x7fff);
  if (0x7fff < uVar9 || CARRY8(uVar9 - 0x8000,(ulonglong)(0x8000000000000000 < in_x2))) {
    local_20 = in_x2 | 0x4000000000000000;
    local_18 = (ushort)in_w3;
    goto LAB_14001aca0;
  }
  if (uVar4 == 0x7fff && param_1 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000) {
    if (in_x2 == 0 && uVar9 == 0) {
LAB_14001ac20:
      pVar3 = (unkuint10 *)&DAT_14002c340;
      goto LAB_14001aca0;
    }
  }
  else {
    if (uVar9 != 0x7fff || in_x2 != 0x8000000000000000) {
      if ((param_1 != (compiler_rt_f80__struct_2_Abi *)0x0 || uVar4 != 0) &&
         (in_x2 != 0 || uVar9 != 0)) {
        uVar10 = LZCOUNT(param_1) & 0x3f;
        iVar6 = 1 - (int)LZCOUNT(param_1);
        if (1 < uVar4 ||
            CARRY8(uVar4 - 2,
                   (ulonglong)((compiler_rt_f80__struct_2_Abi *)0x7fffffffffffffff < param_1))) {
          uVar10 = 0;
          iVar6 = 0;
        }
        param_1 = (compiler_rt_f80__struct_2_Abi *)((longlong)param_1 << uVar10);
        if (~uVar9 == 0xffffffffffffffff ||
            CARRY8(~uVar9 + 1,(ulonglong)(in_x2 < 0x8000000000000000))) {
          uVar4 = LZCOUNT(in_x2);
          in_x2 = in_x2 << (uVar4 & 0x3f);
          iVar6 = (iVar6 - (int)uVar4) + 1;
        }
        goto LAB_14001aabc;
      }
      goto LAB_14001ab98;
    }
    if (param_1 == (compiler_rt_f80__struct_2_Abi *)0x0 && uVar4 == 0) goto LAB_14001ac20;
  }
LAB_14001ab2c:
  local_20 = 0x8000000000000000;
  local_18 = uVar2 | 0x7fff;
  pVar3 = (unkuint10 *)&local_20;
LAB_14001aca0:
  cVar13._10_6_ = 0;
  cVar13._0_10_ = *pVar3;
  return cVar13;
}

