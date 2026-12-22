
/* WARNING: Removing unreachable block (ram,0x0026fedc) */
/* WARNING: Removing unreachable block (ram,0x0026ff70) */
/* WARNING: Removing unreachable block (ram,0x0026ffa4) */
/* WARNING: Removing unreachable block (ram,0x0027003c) */
/* WARNING: Removing unreachable block (ram,0x00270138) */
/* WARNING: Removing unreachable block (ram,0x00270220) */
/* WARNING: Removing unreachable block (ram,0x0026fcc4) */
/* WARNING: Removing unreachable block (ram,0x00270154) */
/* WARNING: Removing unreachable block (ram,0x0027012c) */
/* WARNING: Removing unreachable block (ram,0x00270014) */
/* WARNING: Removing unreachable block (ram,0x0026ff80) */
/* WARNING: Removing unreachable block (ram,0x0026ff40) */
/* WARNING: Removing unreachable block (ram,0x0026fecc) */

ulonglong FUN_0026fcc4(ulonglong local_res7ef,ulonglong *param_2,ulonglong *param_3,
                      ulonglong *param_4)

{
  ushort uVar1;
  ulonglong uVar2;
  longlong lVar3;
  ushort uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  int iVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  longlong lVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  bool bVar15;
  ulonglong local_res79f [2];
  ulonglong local_res7af [2];
  ulonglong local_res7bf;
  ushort local_res7c7;
  ulonglong local_res7cf;
  ushort local_res7d7;
  ulonglong local_res7df;
  ushort local_res7e7;
  short local_res7f7;
  
  uVar13 = *param_3;
  uVar1 = *(ushort *)(param_3 + 1);
  uVar9 = (ulonglong)uVar1;
  uVar14 = *param_4;
  uVar4 = *(ushort *)(param_4 + 1);
  uVar6 = (ulonglong)uVar4;
  uVar2 = uVar9 & 0x7fff;
  uVar5 = (uVar2 + (uVar13 + 0x8000000000000000 < uVar13)) - 0x8000 & 0xffff;
  bVar15 = 0x7fff < uVar5;
  if (uVar5 == 0x8000) {
    bVar15 = 0x8000000000000000 < uVar13 + 0x8000000000000000;
  }
  uVar5 = uVar6 & 0x7fff;
  if (bVar15) {
    uVar7 = (uVar5 + (uVar14 + 0x8000000000000000 < uVar14)) - 0x8000 & 0xffff;
    bVar15 = uVar7 < 0x8000;
    if (uVar7 == 0x8000) {
      bVar15 = uVar14 + 0x8000000000000000 < 0x8000000000000001;
    }
    if (bVar15) goto LAB_0026fe24;
  }
  else {
LAB_0026fe24:
    bVar15 = 0x7ffe < uVar2;
    if (uVar2 == 0x7fff) {
      bVar15 = 0x8000000000000000 < uVar13;
    }
    if (bVar15) {
      param_4 = local_res79f;
      goto LAB_00270254;
    }
    bVar15 = 0x7ffe < uVar5;
    if (uVar5 == 0x7fff) {
      bVar15 = 0x8000000000000000 < uVar14;
    }
    if (bVar15) {
      param_4 = local_res7af;
      goto LAB_00270254;
    }
    if (uVar13 == 0x8000000000000000 && uVar2 == 0x7fff) {
      if (uVar14 == uVar13 && (uVar4 ^ uVar1) == 0x8000) {
        param_3 = &_L__anon_973092512;
      }
      param_4 = param_3;
      goto LAB_00270254;
    }
    if (uVar14 == 0x8000000000000000 && uVar5 == 0x7fff) goto LAB_00270254;
    if (uVar13 == 0 && (uVar1 & 0x7fff) == 0) {
      if (uVar14 == 0 && (uVar4 & 0x7fff) == 0) {
        local_res7bf = 0;
        local_res7c7 = uVar4 & uVar1;
        param_4 = &local_res7bf;
      }
      goto LAB_00270254;
    }
    param_4 = param_3;
    if (uVar14 == 0 && (uVar4 & 0x7fff) == 0) goto LAB_00270254;
  }
  bVar15 = uVar5 <= uVar2;
  if (uVar5 == uVar2) {
    bVar15 = uVar14 <= uVar13;
  }
  uVar5 = uVar9;
  uVar2 = uVar13;
  if (!bVar15) {
    uVar5 = uVar6;
    uVar2 = uVar14;
    uVar6 = uVar9;
    uVar14 = uVar13;
  }
  uVar9 = uVar5 & 0x7fff;
  uVar6 = uVar6 & 0x7fff;
  if ((int)uVar9 == 0) {
    if (uVar2 == 0) {
      uVar9 = 0x50;
    }
    else {
      lVar12 = 0;
      __clzdi2();
      uVar13 = uVar2 >> 0x10;
      __clzdi2();
      uVar9 = lVar12 + 0x40;
      if (uVar2 >> 0x10 != 0) {
        uVar9 = uVar13;
      }
    }
    uVar9 = uVar9 + 0x70 & 0x7f;
    lVar12 = 0;
    __ashlti3(0,uVar2,uVar9);
    uVar9 = 1 - uVar9;
    if ((int)uVar6 != 0) goto LAB_0026fe1c;
LAB_0026ff68:
    if (uVar14 == 0) {
      uVar6 = 0x50;
    }
    else {
      lVar3 = 0;
      __clzdi2();
      uVar13 = uVar14 >> 0x10;
      __clzdi2();
      uVar6 = lVar3 + 0x40;
      if (uVar14 >> 0x10 != 0) {
        uVar6 = uVar13;
      }
    }
    uVar6 = uVar6 + 0x70 & 0x7f;
    lVar3 = 0;
    __ashlti3(0,uVar14,uVar6);
    uVar6 = 1 - uVar6;
  }
  else {
    lVar12 = 0;
    if ((int)uVar6 == 0) goto LAB_0026ff68;
LAB_0026fe1c:
    lVar3 = 0;
  }
  uVar10 = lVar12 << 3 | uVar2 >> 0x3d;
  uVar11 = uVar14 << 3;
  iVar8 = (int)uVar9;
  uVar7 = lVar3 << 3 | uVar14 >> 0x3d | 4;
  uVar13 = uVar7;
  if (iVar8 == (int)uVar6) {
LAB_00270054:
    if (-1 < (longlong)(short)(uVar4 ^ uVar1)) goto LAB_00270064;
LAB_002700cc:
    uVar10 = uVar10 | 4;
    uVar2 = uVar2 * 8;
    if (uVar2 == uVar11 && ((uVar10 ^ uVar13) & 0xffff) == 0) {
      param_4 = &_L__anon_973084257;
      goto LAB_00270254;
    }
    uVar6 = (uVar10 - uVar13) - (ulonglong)(uVar2 < uVar11);
    uVar2 = uVar2 - uVar11;
    if (3 < (uVar6 & 0xffff)) goto LAB_00270168;
    uVar13 = uVar6 << 0x30 | uVar2 >> 0x10;
    uVar14 = uVar13;
    __clzdi2();
    lVar12 = 0;
    __clzdi2();
    uVar9 = lVar12 + 0x40;
    if (uVar13 != 0) {
      uVar9 = uVar14;
    }
    __ashlti3(uVar6,uVar2,uVar9 - 0xd & 0xffffffff);
    iVar8 = iVar8 - (int)(uVar9 - 0xd);
  }
  else {
    uVar9 = uVar9 - uVar6;
    if ((uint)uVar9 < 0x50) {
      uVar6 = uVar11;
      __ashlti3(uVar7,uVar11,0x50 - uVar9 & 0xffffffff);
      uVar13 = lVar3 << 3 & 0xffffU | uVar14 >> 0x3d | 4;
      __lshrti3(uVar13,uVar11,uVar9 & 0xffffffff);
      uVar11 = uVar11 | (uVar6 != 0 || (uVar7 & 0xffff) != 0);
      goto LAB_00270054;
    }
    uVar13 = 0;
    uVar11 = 1;
    if (0x7fffffffffffffff < (ulonglong)(longlong)(short)(uVar4 ^ uVar1)) goto LAB_002700cc;
LAB_00270064:
    uVar2 = uVar11 + uVar2 * 8;
    uVar6 = uVar13 + (uVar10 | 4) + (ulonglong)(uVar2 < uVar11);
    if ((uVar6 & 8) != 0) {
      uVar14 = uVar6 << 0x3f;
      uVar6 = (uVar6 & 0xfffe) >> 1;
      uVar2 = uVar2 >> 1 | uVar14 | uVar11 & 1;
      iVar8 = iVar8 + 1;
    }
LAB_00270168:
    if (0x7ffe < iVar8) {
      local_res7cf = 0x8000000000000000;
      local_res7d7 = (ushort)uVar5 | 0x7fff;
      param_4 = &local_res7cf;
      goto LAB_00270254;
    }
  }
  uVar1 = (ushort)uVar5 & 0x8000;
  if (iVar8 < 1) {
    uVar4 = (ushort)uVar6;
    __lshrti3();
    local_res7df = uVar2;
    local_res7e7 = uVar4 | uVar1;
    param_4 = &local_res7df;
  }
  else {
    uVar6 = uVar2 >> 3 | uVar6 << 0x3d;
    uVar14 = uVar6 + (4 < (uVar2 & 7));
    uVar2 = uVar14 + ((uVar2 & 7) == 4 & uVar14);
    local_res7ef = uVar2 | 0x8000000000000000;
    local_res7f7 = ((ushort)iVar8 | uVar1) + (ushort)(uVar14 < uVar6) + (ushort)(uVar2 < uVar14);
    param_4 = &local_res7ef;
  }
LAB_00270254:
  param_2[1] = param_4[1];
  uVar6 = *param_4;
  *param_2 = uVar6;
  return uVar6;
}

