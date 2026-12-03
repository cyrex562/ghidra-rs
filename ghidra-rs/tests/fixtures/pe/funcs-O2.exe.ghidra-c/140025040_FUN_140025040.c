
void FUN_140025040(undefined1 (*param_1) [16],ulonglong param_2,float param_3)

{
  short sVar1;
  ushort uVar2;
  byte bVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  undefined1 (*pauVar9) [16];
  ulonglong uVar10;
  undefined4 extraout_XMM0_Dc;
  undefined8 extraout_XMM0_Qb;
  
  if (param_2 == 0) {
    uVar7 = 1;
  }
  else {
    uVar2 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar2 != 0) {
      for (; uVar2 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar8 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 0x10;
    if (uVar8 < 0x10) {
      uVar7 = uVar8;
    }
  }
  uVar7 = -uVar7 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar7) - 1 & 0xffff;
  switch(uVar7 >> 2) {
  case 0:
    break;
  case 1:
    *(int *)*param_1 = (int)param_3;
    break;
  case 2:
    *(longlong *)*param_1 = (longlong)param_3;
    break;
  case 3:
    uVar10 = FUN_1400252e0((uint)param_3);
    *(ulonglong *)*param_1 = uVar10;
    *(undefined4 *)(*param_1 + 8) = extraout_XMM0_Dc;
    break;
  case 4:
    uVar10 = FUN_1400252e0((uint)param_3);
    *(ulonglong *)*param_1 = uVar10;
    *(undefined8 *)(*param_1 + 8) = extraout_XMM0_Qb;
    break;
  default:
    uVar8 = (uint)param_3 >> 0x17;
    if ((char)uVar8 == -1) {
LAB_14002518f:
      iVar4 = 0;
    }
    else if ((uVar8 & 0xff) == 0) {
      if (((uint)param_3 & 0x7fffff) == 0) goto LAB_14002518f;
      uVar8 = 0x1f;
      if ((int)param_3 << 9 != 0) {
        for (; (uint)((int)param_3 << 9) >> uVar8 == 0; uVar8 = uVar8 - 1) {
        }
      }
      iVar4 = -0x7e - (uVar8 ^ 0x1f);
    }
    else {
      iVar4 = (uVar8 & 0xff) - 0x7e;
    }
    uVar6 = uVar7 * 8 == iVar4 | 0x18;
    uVar5 = iVar4 - uVar6;
    uVar8 = 0;
    if (0 < (int)uVar5) {
      uVar10 = FUN_140016f10((ulonglong)uVar5,uVar6);
      param_3 = (float)uVar10;
      uVar8 = uVar5;
    }
    uVar5 = uVar8 >> 5;
    iVar4 = (int)param_3 >> 0x18;
    if (uVar5 != 0) {
      uVar10 = (ulonglong)(uVar5 << 2) - 4;
      uVar6 = (uint)uVar10;
      pauVar9 = param_1;
      if ((~uVar6 & 0x1c) != 0) {
        uVar10 = (ulonglong)(((uint)(uVar10 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)*pauVar9 = 0;
          pauVar9 = (undefined1 (*) [16])(*pauVar9 + 4);
          uVar10 = uVar10 - 1;
        } while (uVar10 != 0);
      }
      if (0x1b < uVar6) {
        do {
          *pauVar9 = (undefined1  [16])0x0;
          pauVar9[1] = (undefined1  [16])0x0;
          pauVar9 = pauVar9 + 2;
        } while (pauVar9 != (undefined1 (*) [16])(*param_1 + (uVar5 << 2)));
      }
    }
    *(int *)(*param_1 + uVar5 * 4) = iVar4 << ((byte)uVar8 & 0x1f);
    uVar10 = (ulonglong)(uVar5 * 4) + 4;
    do {
      *(int *)(*param_1 + uVar10) = iVar4;
      uVar10 = uVar10 + 4;
    } while ((uVar7 >> 2) * 4 != uVar10);
    if (uVar7 == 0) {
      param_1 = (undefined1 (*) [16])0x1;
    }
    uVar10 = (ulonglong)(uVar8 >> 3);
    bVar3 = (byte)uVar8 & 7;
    uVar7 = ((int)param_3 & 0x1ffffffU) << bVar3 | (uint)(byte)(~(-1 << bVar3) & (*param_1)[uVar10])
    ;
    if ((~uVar8 & 7) != 0) {
      uVar7 = uVar7 | (uint)(byte)(-2 << bVar3 & (*param_1)[uVar10 + 3]) << 0x18;
    }
    *(uint *)(*param_1 + uVar10) = uVar7;
  }
  return;
}

