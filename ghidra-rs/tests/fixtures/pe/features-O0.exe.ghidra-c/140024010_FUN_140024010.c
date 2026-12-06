
ulonglong FUN_140024010(undefined8 param_1,ulonglong param_2)

{
  uint uVar1;
  short sVar2;
  uint uVar3;
  byte bVar4;
  ushort uVar5;
  uint uVar6;
  ulonglong *in_RCX;
  ulonglong *puVar7;
  longlong lVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  bool bVar14;
  float fVar15;
  undefined4 uVar16;
  undefined4 extraout_XMM0_Db;
  ulonglong local_38;
  ulonglong uStack_30;
  ulonglong local_28;
  longlong local_20;
  
  uVar16 = (undefined4)((ulonglong)param_1 >> 0x20);
  if (param_2 == 0) {
    uVar6 = 1;
  }
  else {
    uVar5 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar10 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 0x10;
    if (uVar10 < 0x10) {
      uVar6 = uVar10;
    }
  }
  uVar6 = -uVar6 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar6) - 1;
  uVar10 = uVar6 & 0xffff;
  uVar13 = (ulonglong)(uVar10 >> 2);
  switch(uVar13) {
  case 0:
    return 0;
  case 1:
    fVar15 = (float)(int)(uint)*in_RCX;
    goto LAB_1400240ed;
  case 2:
    fVar15 = (float)(longlong)*in_RCX;
    goto LAB_1400240ed;
  case 3:
    local_28 = *(longlong *)((longlong)in_RCX + 4) << 0x20 | (ulonglong)(uint)*in_RCX;
    local_20 = *(longlong *)((longlong)in_RCX + 4) >> 0x20;
    puVar7 = &local_28;
    break;
  case 4:
    local_38 = *in_RCX;
    uStack_30 = in_RCX[1];
    puVar7 = &local_38;
    break;
  default:
    if ((ulonglong)uVar10 == 0) {
      lVar8 = 0;
    }
    else {
      uVar11 = *(int *)((longlong)in_RCX + uVar13 * 4 + -4) >> 0x1f;
      lVar8 = 0;
      do {
        uVar13 = uVar13 - 1;
        uVar1 = *(uint *)((longlong)in_RCX + uVar13 * 4);
        uVar9 = uVar1 ^ uVar11;
        uVar3 = 0x1f;
        if (uVar9 != 0) {
          for (; uVar9 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar8 = (ulonglong)(uVar3 ^ 0x1f) + lVar8;
      } while ((uVar1 == uVar11) && (uVar13 != 0));
    }
    uVar12 = ((ulonglong)uVar10 * 8 + 1) - lVar8;
    uVar13 = 0;
    if (0xd < uVar12) {
      uVar13 = uVar12 - 0xe;
    }
    uVar12 = uVar13 >> 5;
    bVar4 = (byte)uVar13;
    if (uVar12 != 0) {
      lVar8 = 0;
      do {
        if (*(int *)((longlong)in_RCX + lVar8) != 0) {
          bVar14 = true;
          goto LAB_14002419b;
        }
        lVar8 = lVar8 + 4;
      } while (uVar12 * 4 != lVar8);
    }
    bVar14 = (*(uint *)((longlong)in_RCX + uVar12 * 4) & ~(-1 << (bVar4 & 0x1f))) != 0;
LAB_14002419b:
    if ((short)uVar6 == 0) {
      in_RCX = (ulonglong *)0x1;
    }
    uVar6 = (uint)(*(ushort *)((longlong)in_RCX + (uVar13 >> 3)) >> (bVar4 & 7));
    if (2 < (bVar4 & 7)) {
      uVar6 = (uint)*(byte *)((longlong)in_RCX + (uVar13 >> 3) + 2) <<
              (0xe - (bVar4 + 6 & 7) & 0x1f) | uVar6;
    }
    uVar12 = FUN_1400275e0(CONCAT44(uVar16,(float)((int)(short)((uVar6 | bVar14) << 2) >> 2)));
    uVar13 = FUN_14001a9e0(uVar12,(int)uVar13);
    return uVar13;
  }
  fVar15 = (float)FUN_140023e20(puVar7);
  uVar16 = extraout_XMM0_Db;
LAB_1400240ed:
  uVar13 = FUN_1400275e0(CONCAT44(uVar16,fVar15));
  return uVar13;
}

