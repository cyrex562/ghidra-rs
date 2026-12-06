
ulonglong FUN_1400223e0(ulonglong *param_1,ulonglong param_2)

{
  uint uVar1;
  short sVar2;
  uint uVar3;
  uint7 uVar4;
  byte bVar5;
  byte bVar6;
  ushort uVar7;
  uint uVar8;
  longlong lVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  bool bVar16;
  undefined4 extraout_XMM0_Dc;
  undefined4 extraout_XMM0_Dd;
  ulonglong local_68;
  ulonglong uStack_60;
  undefined1 local_58 [16];
  ulonglong local_48;
  longlong local_40;
  ulonglong local_38;
  longlong local_30;
  
  if (param_2 == 0) {
    uVar8 = 1;
  }
  else {
    uVar7 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar7 != 0) {
      for (; uVar7 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar11 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar8 = 0x10;
    if (uVar11 < 0x10) {
      uVar8 = uVar11;
    }
  }
  uVar8 = -uVar8 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar8) - 1;
  uVar11 = uVar8 & 0xffff;
  uVar14 = (ulonglong)(uVar11 >> 2);
  switch(uVar14) {
  case 0:
    uVar14 = 0;
    break;
  case 1:
    uVar14 = FUN_140022800((uint)*param_1);
    break;
  case 2:
    uVar14 = FUN_140022780(*param_1);
    break;
  case 3:
    local_48 = *(longlong *)((longlong)param_1 + 4) << 0x20 | (ulonglong)(uint)*param_1;
    local_40 = *(longlong *)((longlong)param_1 + 4) >> 0x20;
    uVar14 = FUN_140022650(&local_48);
    break;
  case 4:
    local_68 = *param_1;
    uStack_60 = param_1[1];
    uVar14 = FUN_140022650(&local_68);
    break;
  default:
    if ((ulonglong)uVar11 == 0) {
      lVar9 = 0;
    }
    else {
      uVar12 = *(int *)((longlong)param_1 + uVar14 * 4 + -4) >> 0x1f;
      lVar9 = 0;
      do {
        uVar14 = uVar14 - 1;
        uVar1 = *(uint *)((longlong)param_1 + uVar14 * 4);
        uVar10 = uVar1 ^ uVar12;
        uVar3 = 0x1f;
        if (uVar10 != 0) {
          for (; uVar10 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar9 = (ulonglong)(uVar3 ^ 0x1f) + lVar9;
      } while ((uVar1 == uVar12) && (uVar14 != 0));
    }
    uVar13 = ((ulonglong)uVar11 * 8 + 1) - lVar9;
    uVar14 = 0;
    if (0x73 < uVar13) {
      uVar14 = uVar13 - 0x74;
    }
    uVar13 = uVar14 >> 5;
    bVar5 = (byte)uVar14;
    if (uVar13 != 0) {
      lVar9 = 0;
      do {
        if (*(int *)((longlong)param_1 + lVar9) != 0) {
          bVar16 = true;
          goto LAB_14002257b;
        }
        lVar9 = lVar9 + 4;
      } while (uVar13 * 4 != lVar9);
    }
    bVar16 = (*(uint *)((longlong)param_1 + uVar13 * 4) & ~(-1 << (bVar5 & 0x1f))) != 0;
LAB_14002257b:
    if ((short)uVar8 == 0) {
      param_1 = (ulonglong *)0x1;
    }
    uVar13 = uVar14 >> 3;
    uVar8 = *(uint *)((longlong)param_1 + uVar13 + 6);
    uVar4 = CONCAT25(*(undefined2 *)((longlong)param_1 + uVar13 + 0xd),
                     CONCAT14(*(undefined1 *)((longlong)param_1 + uVar13 + 0xc),
                              uVar8 >> 0x10 |
                              (uint)*(ushort *)((longlong)param_1 + uVar13 + 10) << 0x10));
    bVar6 = bVar5 & 7;
    uVar15 = (ulonglong)(uVar4 >> bVar6);
    if (4 < bVar6) {
      uVar15 = uVar15 | (ulonglong)*(byte *)((longlong)param_1 + uVar13 + 0xf) <<
                        (0x74 - (bVar5 & 3) & 0x3f);
    }
    local_38 = ((ulonglong)uVar8 << 0x30 |
               (ulonglong)
               CONCAT42(*(undefined4 *)((longlong)param_1 + uVar13 + 2),
                        *(undefined2 *)((longlong)param_1 + uVar13))) >> bVar6 |
               (ulonglong)uVar4 << 0x40 - bVar6 | (ulonglong)bVar16;
    local_30 = (longlong)(uVar15 << 0xc) >> 0xc;
    uVar13 = FUN_140022650(&local_38);
    local_58._8_4_ = extraout_XMM0_Dc;
    local_58._0_8_ = uVar13;
    local_58._12_4_ = extraout_XMM0_Dd;
    uVar14 = FUN_14000c120((ulonglong *)local_58,(int)uVar14);
  }
  return uVar14;
}

