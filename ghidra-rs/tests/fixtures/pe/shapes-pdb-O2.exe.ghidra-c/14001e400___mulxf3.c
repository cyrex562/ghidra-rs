
undefined1 __cdecl __mulxf3(float10 *param_1,float10 *param_2,float10 *param_3)

{
  byte bVar1;
  byte bVar2;
  ushort uVar3;
  int iVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ushort uVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  ulonglong local_88;
  ushort uStack_80;
  ulonglong local_78;
  ushort uStack_70;
  
  local_88 = SUB108(*param_2,0);
  uStack_80 = (ushort)((unkuint10)*param_2 >> 0x40);
  local_78 = SUB108(*param_3,0);
  uStack_70 = (ushort)((unkuint10)*param_3 >> 0x40);
  uVar10 = (uStack_70 ^ uStack_80) & 0x8000;
  uVar9 = 0;
  if (((uStack_80 & 0x7fff) - 0x7fff < 0xffff8002) || ((uStack_70 & 0x7fff) - 0x7fff < 0xffff8002))
  {
    uVar13 = (ulonglong)(uStack_80 & 0x7fff);
    if (0x7fff < uVar13 || 0x7fff - uVar13 < (ulonglong)(0x8000000000000000 < local_88)) {
      uVar9 = local_88 | 0x4000000000000000;
      uVar10 = uStack_80;
      goto LAB_14001e63f;
    }
    uVar6 = (ulonglong)(uStack_70 & 0x7fff);
    if (0x7fff < uVar6 || 0x7fff - uVar6 < (ulonglong)(0x8000000000000000 < local_78)) {
      uVar9 = local_78 | 0x4000000000000000;
      uVar10 = uStack_70;
      goto LAB_14001e63f;
    }
    if (uVar13 == 0x7fff && local_88 == 0x8000000000000000) {
      uVar9 = 0x8000000000000000;
      uVar3 = 0x7fff;
      if (local_78 != 0 || uVar6 != 0) goto LAB_14001e63c;
    }
    else {
      if (uVar6 != 0x7fff || local_78 != 0x8000000000000000) {
        if ((local_88 == 0 && uVar13 == 0) || (local_78 == 0 && uVar6 == 0)) goto LAB_14001e63f;
        iVar4 = 0;
        if (uVar13 == 0 || uVar13 - 1 < (ulonglong)(local_88 < 0x8000000000000000)) {
          uVar13 = 0x3f;
          if (local_88 != 0) {
            for (; local_88 >> uVar13 == 0; uVar13 = uVar13 - 1) {
            }
          }
          local_88 = local_88 << ((byte)(uVar13 ^ 0x3f) & 0x3f);
          iVar4 = 1 - (int)(uVar13 ^ 0x3f);
        }
        if (uVar6 == 0 || uVar6 - 1 < (ulonglong)(local_78 < 0x8000000000000000)) {
          uVar13 = 0x3f;
          if (local_78 != 0) {
            for (; local_78 >> uVar13 == 0; uVar13 = uVar13 - 1) {
            }
          }
          local_78 = local_78 << ((byte)(uVar13 ^ 0x3f) & 0x3f);
          iVar4 = (iVar4 - (int)(uVar13 ^ 0x3f)) + 1;
        }
        goto LAB_14001e484;
      }
      if (local_88 != 0 || uVar13 != 0) {
        uVar10 = uVar10 | 0x7fff;
        uVar9 = 0x8000000000000000;
        goto LAB_14001e63f;
      }
    }
    uVar10 = 0x7fff;
    uVar9 = 0xc000000000000000;
  }
  else {
    iVar4 = 0;
LAB_14001e484:
    uVar7 = local_78 >> 0x20 | 0x80000000;
    uVar12 = uVar7 * (local_88 & 0xffffffff);
    uVar13 = (local_88 & 0xffffffff) * (local_78 & 0xffffffff);
    uVar11 = local_88 >> 0x20 | 0x80000000;
    uVar6 = (local_78 & 0xffffffff) * uVar11;
    uVar8 = (uVar6 & 0xffffffff) + (uVar12 & 0xffffffff) + (uVar13 >> 0x20);
    uVar13 = uVar13 & 0xffffffff | uVar8 << 0x20;
    uVar6 = (uVar8 >> 0x20) + (uVar6 >> 0x20) + (uVar12 >> 0x20) + uVar11 * uVar7;
    iVar4 = iVar4 + -0x3fff + (uStack_80 & 0x7fff) + (uStack_70 & 0x7fff);
    if ((longlong)uVar6 < 0) {
      iVar4 = iVar4 + 1;
    }
    else {
      uVar6 = uVar6 * 2 | (uVar8 & 0xffffffff) >> 0x1f;
      uVar13 = uVar13 * 2;
    }
    if (0x7ffe < iVar4) {
      uVar9 = 0x8000000000000000;
      uVar10 = uVar10 | 0x7fff;
      goto LAB_14001e63f;
    }
    if (iVar4 < 1) {
      if (0x3f < 1U - iVar4) goto LAB_14001e63f;
      bVar1 = (char)iVar4 - 1;
      bVar2 = (byte)(1U - iVar4);
      uVar13 = (ulonglong)(uVar13 << (bVar1 & 0x3f) != 0) |
               uVar13 >> (bVar2 & 0x3f) | uVar6 << (bVar1 & 0x3f);
      uVar6 = uVar6 >> (bVar2 & 0x3f) | 0x8000000000000000;
      iVar4 = 0;
    }
    uVar9 = (0x8000000000000000 < uVar13) + uVar6;
    uVar7 = (ulonglong)((uint)uVar9 & (uint)(uVar13 == 0x8000000000000000));
    uVar8 = uVar7 + uVar9;
    uVar5 = iVar4 + (uint)CARRY8((ulonglong)(0x8000000000000000 < uVar13),uVar6) +
            (uint)CARRY8(uVar7,uVar9);
    uVar3 = (ushort)uVar5;
    uVar9 = uVar8 | 0x8000000000000000;
    if ((uVar5 & 0xffff) == 0) {
      uVar3 = 0;
      uVar9 = uVar8 & 0x7fffffffffffffff;
    }
LAB_14001e63c:
    uVar10 = uVar10 | uVar3;
  }
LAB_14001e63f:
  *(ulonglong *)param_1 = uVar9;
  *(ushort *)((longlong)param_1 + 8) = uVar10;
  return (char)param_1;
}

