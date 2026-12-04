
ulonglong FUN_140020990(ulonglong *param_1,ulonglong param_2)

{
  short sVar1;
  uint uVar2;
  uint7 uVar3;
  byte bVar4;
  byte bVar5;
  ushort uVar6;
  uint uVar7;
  ulonglong uVar8;
  uint uVar9;
  longlong lVar10;
  longlong lVar11;
  ulonglong uVar12;
  bool bVar13;
  ulonglong uVar14;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dd;
  undefined1 local_38 [16];
  
  if (param_2 == 0) {
    uVar7 = 1;
  }
  else {
    uVar6 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar9 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 0x10;
    if (uVar9 < 0x10) {
      uVar7 = uVar9;
    }
  }
  uVar7 = -uVar7 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar7) - 1;
  uVar9 = uVar7 & 0xffff;
  uVar8 = (ulonglong)uVar9;
  uVar14 = (ulonglong)(uVar9 >> 2);
  switch(uVar14) {
  case 0:
    uVar14 = 0;
    break;
  case 1:
    uVar14 = FUN_140020d40((uint)*param_1);
    break;
  case 2:
    uVar14 = FUN_140020cd0(*param_1);
    break;
  case 3:
    uVar14 = FUN_140020be0(*(ulonglong *)((longlong)param_1 + 4) << 0x20 | (ulonglong)(uint)*param_1
                           ,*(ulonglong *)((longlong)param_1 + 4) >> 0x20);
    break;
  case 4:
    uVar14 = FUN_140020be0(*param_1,param_1[1]);
    break;
  default:
    if (uVar8 == 0) {
      lVar10 = 0;
    }
    else {
      lVar11 = -1;
      lVar10 = 0;
      do {
        uVar9 = *(uint *)((longlong)param_1 + lVar11 * 4 + uVar8);
        uVar2 = 0x1f;
        if (uVar9 != 0) {
          for (; uVar9 >> uVar2 == 0; uVar2 = uVar2 - 1) {
          }
        }
        lVar10 = (ulonglong)(uVar2 ^ 0x1f) + lVar10;
      } while ((uVar9 == 0) && (uVar12 = -lVar11, lVar11 = lVar11 + -1, uVar12 != uVar14));
    }
    uVar8 = uVar8 * 8 - lVar10;
    uVar14 = 0;
    if (0x72 < uVar8) {
      uVar14 = uVar8 - 0x73;
    }
    uVar9 = (uint)uVar14 >> 5;
    bVar4 = (byte)uVar14;
    if (uVar9 != 0) {
      uVar8 = 0;
      do {
        if (*(int *)((longlong)param_1 + uVar8) != 0) {
          bVar13 = true;
          goto LAB_140020b1b;
        }
        uVar8 = uVar8 + 4;
      } while (uVar9 * 4 != uVar8);
    }
    bVar13 = (*(uint *)((longlong)param_1 + (ulonglong)uVar9 * 4) & ~(-1 << (bVar4 & 0x1f))) != 0;
LAB_140020b1b:
    if ((short)uVar7 == 0) {
      param_1 = (ulonglong *)0x1;
    }
    uVar8 = uVar14 >> 3;
    uVar7 = *(uint *)((longlong)param_1 + uVar8 + 6);
    uVar3 = CONCAT25(*(undefined2 *)((longlong)param_1 + uVar8 + 0xd),
                     CONCAT14(*(undefined1 *)((longlong)param_1 + uVar8 + 0xc),
                              uVar7 >> 0x10 |
                              (uint)*(ushort *)((longlong)param_1 + uVar8 + 10) << 0x10));
    bVar5 = bVar4 & 7;
    uVar12 = (ulonglong)(uVar3 >> bVar5);
    if (5 < bVar5) {
      uVar12 = uVar12 | (ulonglong)*(byte *)((longlong)param_1 + uVar8 + 0xf) <<
                        (0x73 - (bVar4 + 3 & 7) & 0x3f);
    }
    uVar8 = FUN_140020be0(((ulonglong)uVar7 << 0x30 |
                          (ulonglong)
                          CONCAT42(*(undefined4 *)((longlong)param_1 + uVar8 + 2),
                                   *(undefined2 *)((longlong)param_1 + uVar8))) >> bVar5 |
                          (ulonglong)uVar3 << 0x40 - bVar5 | (ulonglong)bVar13,
                          uVar12 & 0x7ffffffffffff);
    local_38._8_4_ = extraout_XMM0_Dc;
    local_38._0_8_ = uVar8;
    local_38._12_4_ = extraout_XMM0_Dd;
    uVar14 = FUN_14000bb90((ulonglong *)local_38,(uint)uVar14);
  }
  return uVar14;
}

