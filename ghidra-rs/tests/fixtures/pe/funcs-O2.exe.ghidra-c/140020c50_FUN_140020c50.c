
ulonglong FUN_140020c50(undefined8 param_1,ulonglong param_2)

{
  short sVar1;
  uint uVar2;
  ulonglong uVar3;
  byte bVar4;
  ulonglong uVar5;
  ushort uVar6;
  uint uVar7;
  ulonglong *in_RCX;
  ulonglong *puVar8;
  ulonglong uVar9;
  uint uVar10;
  longlong lVar11;
  char cVar12;
  longlong lVar13;
  bool bVar14;
  float fVar15;
  undefined4 uVar16;
  undefined4 extraout_XMM0_Db;
  ulonglong local_38;
  ulonglong uStack_30;
  ulonglong local_28;
  ulonglong local_20;
  
  uVar16 = (undefined4)((ulonglong)param_1 >> 0x20);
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
    uVar10 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 0x10;
    if (uVar10 < 0x10) {
      uVar7 = uVar10;
    }
  }
  uVar7 = -uVar7 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar7) - 1;
  uVar10 = uVar7 & 0xffff;
  uVar9 = (ulonglong)uVar10;
  uVar5 = (ulonglong)(uVar10 >> 2);
  switch(uVar5) {
  case 0:
    return 0;
  case 1:
    uVar5 = (ulonglong)(uint)*in_RCX;
    break;
  case 2:
    uVar5 = *in_RCX;
    if ((longlong)uVar5 < 0) {
      fVar15 = (float)uVar5;
      goto LAB_140020d4c;
    }
    break;
  case 3:
    local_20 = *(ulonglong *)((longlong)in_RCX + 4) >> 0x20;
    local_28 = *(ulonglong *)((longlong)in_RCX + 4) << 0x20 | (ulonglong)(uint)*in_RCX;
    puVar8 = &local_28;
    goto LAB_140020d3e;
  case 4:
    local_38 = *in_RCX;
    uStack_30 = in_RCX[1];
    puVar8 = &local_38;
LAB_140020d3e:
    fVar15 = (float)FUN_140020ab0(puVar8);
    uVar16 = extraout_XMM0_Db;
    goto LAB_140020d4c;
  default:
    if (uVar9 == 0) {
      lVar11 = 0;
    }
    else {
      lVar13 = -1;
      lVar11 = 0;
      do {
        uVar10 = *(uint *)((longlong)in_RCX + lVar13 * 4 + uVar9);
        uVar2 = 0x1f;
        if (uVar10 != 0) {
          for (; uVar10 >> uVar2 == 0; uVar2 = uVar2 - 1) {
          }
        }
        lVar11 = (ulonglong)(uVar2 ^ 0x1f) + lVar11;
      } while ((uVar10 == 0) && (uVar3 = -lVar13, lVar13 = lVar13 + -1, uVar3 != uVar5));
    }
    uVar9 = uVar9 * 8 - lVar11;
    uVar5 = 0;
    if (0xc < uVar9) {
      uVar5 = uVar9 - 0xd;
    }
    uVar10 = (uint)uVar5 >> 5;
    bVar4 = (byte)uVar5;
    if (uVar10 != 0) {
      uVar9 = 0;
      do {
        if (*(int *)((longlong)in_RCX + uVar9) != 0) {
          bVar14 = true;
          goto LAB_140020dfb;
        }
        uVar9 = uVar9 + 4;
      } while (uVar10 * 4 != uVar9);
    }
    bVar14 = (*(uint *)((longlong)in_RCX + (ulonglong)uVar10 * 4) & ~(-1 << (bVar4 & 0x1f))) != 0;
LAB_140020dfb:
    if ((short)uVar7 == 0) {
      in_RCX = (ulonglong *)0x1;
    }
    cVar12 = (char)(bVar4 << 5) >> 5;
    uVar7 = (uint)(*(ushort *)((longlong)in_RCX + (uVar5 >> 3)) >> (bVar4 & 7));
    if (cVar12 < '\0') {
      uVar7 = (uint)*(byte *)((longlong)in_RCX + (uVar5 >> 3) + 2) <<
              (0xd - (cVar12 + 5U & 7) & 0x1f) | uVar7;
    }
    uVar9 = FUN_1400258b0(CONCAT44(uVar16,(float)(uVar7 & 0x1fff | (uint)bVar14)));
    uVar5 = FUN_140018cb0(uVar9,(uint)uVar5);
    return uVar5;
  }
  fVar15 = (float)(longlong)uVar5;
LAB_140020d4c:
  uVar5 = FUN_1400258b0(CONCAT44(uVar16,fVar15));
  return uVar5;
}

