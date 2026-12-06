
void FUN_1400256f0(ulonglong *param_1,ulonglong param_2)

{
  short sVar1;
  ushort uVar2;
  ulonglong *puVar3;
  uint uVar4;
  char cVar5;
  byte bVar6;
  uint uVar7;
  ulonglong uVar8;
  float fVar9;
  ulonglong uVar10;
  undefined4 extraout_XMM0_Dc;
  ulonglong extraout_XMM0_Qb;
  undefined1 in_XMM2 [16];
  
  if (param_2 == 0) {
    uVar4 = 1;
  }
  else {
    uVar2 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar2 != 0) {
      for (; uVar2 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar7 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar4 = 0x10;
    if (uVar7 < 0x10) {
      uVar4 = uVar7;
    }
  }
  uVar4 = -uVar4 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar4) - 1 & 0xffff;
  uVar10 = (ulonglong)uVar4;
  switch(uVar4 >> 2) {
  case 0:
    break;
  case 1:
    fVar9 = (float)FUN_140028290();
    *(int *)param_1 = (int)(longlong)fVar9;
    break;
  case 2:
    fVar9 = (float)FUN_140028290();
    *param_1 = (longlong)(fVar9 - 9.223372e+18) & (longlong)fVar9 >> 0x3f | (longlong)fVar9;
    break;
  case 3:
    uVar4 = FUN_140028290();
    uVar10 = FUN_140025580(uVar4);
    *param_1 = uVar10;
    *(undefined4 *)(param_1 + 1) = extraout_XMM0_Dc;
    break;
  case 4:
    uVar4 = FUN_140028290();
    uVar10 = FUN_140025580(uVar4);
    *param_1 = uVar10;
    param_1[1] = extraout_XMM0_Qb;
    break;
  default:
    bVar6 = 0;
    if (((in_XMM2[1] >> 2) - 1 & 0x1f) < 0x1e) {
      uVar2 = in_XMM2._0_2_ >> 10 & 0x1f;
      cVar5 = '\x19';
      if (0x19 < uVar2) {
        cVar5 = (char)uVar2;
      }
      bVar6 = cVar5 - 0x19;
    }
    fVar9 = (float)FUN_140028290();
    if (uVar10 == 0) {
      param_1 = (ulonglong *)0x1;
    }
    else {
      uVar4 = (uint)(uVar10 - 4);
      puVar3 = param_1;
      if ((~uVar4 & 0x1c) != 0) {
        uVar8 = (ulonglong)(((uint)(uVar10 - 4 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)puVar3 = 0;
          puVar3 = (ulonglong *)((longlong)puVar3 + 4);
          uVar8 = uVar8 - 1;
        } while (uVar8 != 0);
      }
      if (0x1b < uVar4) {
        do {
          *puVar3 = 0;
          puVar3[1] = 0;
          puVar3[2] = 0;
          puVar3[3] = 0;
          puVar3 = puVar3 + 4;
        } while (puVar3 != (ulonglong *)(uVar10 + (longlong)param_1));
      }
    }
    uVar2 = (ushort)(((int)fVar9 & 0xffffU) << (bVar6 & 0x1f)) |
            (ushort)(byte)(~(-1 << (bVar6 & 0x1f)) & (byte)*param_1);
    if ((bVar6 & 7) < 6) {
      if ((bVar6 & 7) != 5) {
        uVar2 = uVar2 | (ushort)(-2 << (bVar6 + 2 & 7) & *(byte *)((longlong)param_1 + 1)) << 8;
      }
    }
    else {
      bVar6 = bVar6 + 3 & 7;
      *(byte *)((longlong)param_1 + 2) =
           (byte)(((int)fVar9 & 0xffffU) >> (0xb - bVar6 & 0x1f)) |
           (*(byte *)((longlong)param_1 + 2) >> bVar6) << bVar6;
    }
    *(ushort *)param_1 = uVar2;
  }
  return;
}

