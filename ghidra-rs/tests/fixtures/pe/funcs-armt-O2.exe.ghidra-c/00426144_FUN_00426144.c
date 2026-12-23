
void FUN_00426144(int *param_1,uint param_2)

{
  byte bVar1;
  byte bVar2;
  uint uVar3;
  uint *puVar4;
  int iVar5;
  uint uVar6;
  int extraout_r2;
  int extraout_r2_00;
  uint uVar7;
  uint uVar8;
  byte *pbVar9;
  int extraout_r3;
  byte bVar10;
  uint uVar11;
  uint uVar12;
  double in_d0;
  longlong lVar13;
  undefined8 uVar14;
  
  uVar3 = 1;
  if ((param_2 != 0) &&
     (uVar3 = 1 << (0x20U - LZCOUNT(((param_2 + 7 & 0x1fff8) >> 3) - 1 & 0xffff) & 0xff) & 0x1ffff,
     7 < uVar3)) {
    uVar3 = 8;
  }
  uVar6 = (param_2 & 0xffff) >> 3;
  if ((param_2 & 7) != 0) {
    uVar6 = uVar6 + 1;
  }
  uVar11 = (uVar6 + uVar3) - 1 & -uVar3;
  uVar6 = uVar11 & 0xffff;
  puVar4 = (uint *)(uVar6 >> 2);
  uVar12 = SUB84(in_d0,0);
  uVar3 = (uint)((ulonglong)in_d0 >> 0x20);
  switch(puVar4) {
  case (uint *)0x0:
    return;
  case (uint *)0x1:
    *param_1 = (uint)(0.0 < in_d0) * (int)(longlong)in_d0;
    return;
  case (uint *)0x2:
    uVar14 = FUN_00426412(uVar12,uVar3);
    *(undefined8 *)param_1 = uVar14;
    return;
  case (uint *)0x3:
    uVar14 = FUN_0042631a(uVar12,uVar3,puVar4);
    *(undefined8 *)param_1 = uVar14;
    param_1[2] = extraout_r2_00;
    return;
  case (uint *)0x4:
    uVar14 = FUN_0042631a(uVar12,uVar3,puVar4);
    *(undefined8 *)param_1 = uVar14;
    param_1[2] = extraout_r2;
    param_1[3] = extraout_r3;
    return;
  }
  if (((uVar3 & 0x7fffffff) >> 0x14) - 1 < 0x7fe) {
    uVar7 = uVar3 >> 0x14 & 0x7ff;
    uVar8 = uVar7;
    if (uVar7 < 0x434) {
      uVar8 = 0x433;
    }
    uVar8 = uVar8 + 0x7ffffbcd & 0x7fffffff;
    if (0x433 < uVar7) {
      if ((uVar3 & 0xfffff | 0x3fe00000) < 0x7ff00000) {
        lVar13 = ((ulonglong)(uVar3 & 0x800fffff | 0x43300000) << 0x20) +
                 ((ulonglong)in_d0 & 0xffffffff);
        uVar14 = FUN_00426412((uint)lVar13,(uint)((ulonglong)lVar13 >> 0x20));
      }
      else {
        lVar13 = ((ulonglong)(uVar3 & 0x800fffff | 0x3fe00000) << 0x20) +
                 ((ulonglong)in_d0 & 0xffffffff);
        uVar14 = FUN_00426412((uint)lVar13,(uint)((ulonglong)lVar13 >> 0x20));
      }
      goto joined_r0x0042623e;
    }
  }
  else {
    uVar8 = 0;
  }
  uVar14 = FUN_00426412(uVar12,uVar3);
joined_r0x0042623e:
  if ((uVar11 & 0xffff) == 0) {
    param_1 = (int *)0x1;
  }
  else {
    uVar3 = 0;
    do {
      *(undefined4 *)((int)param_1 + uVar3) = 0;
      uVar3 = uVar3 + 4;
    } while (uVar6 != uVar3);
  }
  uVar3 = (uint)((ulonglong)uVar14 >> 0x20);
  uVar6 = uVar8 & 7;
  bVar1 = *(byte *)((int)param_1 + (uVar8 >> 3));
  uVar11 = ((uint)uVar14 >> 1) >> (uVar6 ^ 0x1f) | uVar3 << uVar6;
  iVar5 = (uint)uVar14 << uVar6;
  pbVar9 = (byte *)((int)param_1 + (uVar8 >> 3));
  if ((int)(uVar8 << 0x1d) >> 0x1d < 0) {
    uVar12 = uVar8 + 5 & 7;
    pbVar9[7] = (byte)(uVar3 >> (0x35 - uVar12 & 0x1f)) | (pbVar9[7] >> uVar12) << uVar12;
    bVar10 = (byte)((uVar11 & 0xffffff) >> 0x10);
    bVar2 = (byte)((uVar11 & 0xffffff) >> 8);
  }
  else {
    bVar10 = (byte)((uVar11 & 0xffffff) >> 0x10);
    bVar2 = (byte)((uVar11 & 0xffffff) >> 8);
    if (uVar6 != 3) {
      bVar10 = bVar10 | (byte)(-2 << (uVar8 & 7 | 4)) & pbVar9[6];
    }
  }
  pbVar9[6] = bVar10;
  pbVar9[5] = bVar2;
  pbVar9[4] = (byte)uVar11;
  pbVar9[3] = (byte)((uint)iVar5 >> 0x18);
  pbVar9[2] = (byte)((uint)iVar5 >> 0x10);
  pbVar9[1] = (byte)((uint)iVar5 >> 8);
  *pbVar9 = (byte)iVar5 | bVar1 & ~(byte)(-1 << uVar6);
  return;
}

