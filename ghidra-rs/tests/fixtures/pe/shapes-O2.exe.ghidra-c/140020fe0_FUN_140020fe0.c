
double FUN_140020fe0(ulonglong *param_1,ulonglong param_2)

{
  short sVar1;
  uint uVar2;
  double dVar3;
  byte bVar4;
  ushort uVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong *puVar8;
  ulonglong uVar9;
  longlong lVar10;
  uint uVar11;
  longlong lVar12;
  ulonglong uVar13;
  bool bVar14;
  ulonglong local_38;
  ulonglong uStack_30;
  ulonglong local_28;
  ulonglong local_20;
  
  if (param_2 == 0) {
    uVar6 = 1;
  }
  else {
    uVar5 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar11 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 0x10;
    if (uVar11 < 0x10) {
      uVar6 = uVar11;
    }
  }
  uVar6 = -uVar6 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar6) - 1;
  uVar11 = uVar6 & 0xffff;
  uVar9 = (ulonglong)uVar11;
  uVar7 = (ulonglong)(uVar11 >> 2);
  switch(uVar7) {
  case 0:
    return 0.0;
  case 1:
    return (double)(uint)*param_1;
  case 2:
    return ((double)CONCAT44(0x45300000,(int)(*param_1 >> 0x20)) - 1.9342813113834067e+25) +
           ((double)CONCAT44(0x43300000,(int)*param_1) - 4503599627370496.0);
  case 3:
    local_20 = *(ulonglong *)((longlong)param_1 + 4) >> 0x20;
    local_28 = *(ulonglong *)((longlong)param_1 + 4) << 0x20 | (ulonglong)(uint)*param_1;
    puVar8 = &local_28;
    break;
  case 4:
    local_38 = *param_1;
    uStack_30 = param_1[1];
    puVar8 = &local_38;
    break;
  default:
    if (uVar9 == 0) {
      lVar10 = 0;
    }
    else {
      lVar12 = -1;
      lVar10 = 0;
      do {
        uVar11 = *(uint *)((longlong)param_1 + lVar12 * 4 + uVar9);
        uVar2 = 0x1f;
        if (uVar11 != 0) {
          for (; uVar11 >> uVar2 == 0; uVar2 = uVar2 - 1) {
          }
        }
        lVar10 = (ulonglong)(uVar2 ^ 0x1f) + lVar10;
      } while ((uVar11 == 0) && (uVar13 = -lVar12, lVar12 = lVar12 + -1, uVar13 != uVar7));
    }
    uVar9 = uVar9 * 8 - lVar10;
    uVar7 = 0;
    if (0x36 < uVar9) {
      uVar7 = uVar9 - 0x37;
    }
    uVar11 = (uint)uVar7 >> 5;
    bVar4 = (byte)uVar7;
    if (uVar11 != 0) {
      uVar9 = 0;
      do {
        if (*(int *)((longlong)param_1 + uVar9) != 0) {
          bVar14 = true;
          goto LAB_14002118b;
        }
        uVar9 = uVar9 + 4;
      } while (uVar11 * 4 != uVar9);
    }
    bVar14 = (*(uint *)((longlong)param_1 + (ulonglong)uVar11 * 4) & ~(-1 << (bVar4 & 0x1f))) != 0;
LAB_14002118b:
    if ((short)uVar6 == 0) {
      param_1 = (ulonglong *)0x1;
    }
    uVar9 = uVar7 >> 3;
    uVar13 = (ulonglong)
             (CONCAT25(*(undefined2 *)((longlong)param_1 + uVar9 + 5),
                       CONCAT14(*(undefined1 *)((longlong)param_1 + uVar9 + 4),
                                *(undefined4 *)((longlong)param_1 + uVar9))) >> (bVar4 & 7));
    if (1 < (bVar4 & 7)) {
      uVar13 = uVar13 | (ulonglong)*(byte *)((longlong)param_1 + uVar9 + 7) <<
                        (bVar4 - 1 & 7 ^ 0x37);
    }
    dVar3 = FUN_14000a660((ulonglong)bVar14 | uVar13 & 0x7fffffffffffff,uVar7);
    return dVar3;
  }
  dVar3 = (double)FUN_140021210(puVar8);
  return dVar3;
}

