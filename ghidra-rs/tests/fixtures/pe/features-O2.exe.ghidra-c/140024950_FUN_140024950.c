
void FUN_140024950(ulonglong *param_1,ulonglong param_2,float param_3)

{
  short sVar1;
  byte bVar2;
  ushort uVar3;
  uint uVar4;
  ulonglong *puVar5;
  uint uVar6;
  float fVar7;
  int iVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  undefined4 extraout_XMM0_Dc;
  ulonglong extraout_XMM0_Qb;
  
  if (param_2 == 0) {
    uVar4 = 1;
  }
  else {
    uVar3 = (short)(((int)param_2 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar3 != 0) {
      for (; uVar3 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar6 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar4 = 0x10;
    if (uVar6 < 0x10) {
      uVar4 = uVar6;
    }
  }
  uVar4 = -uVar4 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   + uVar4) - 1 & 0xffff;
  uVar10 = (ulonglong)uVar4;
  switch(uVar4 >> 2) {
  case 0:
    goto switchD_1400249e0_caseD_0;
  case 1:
    *(int *)param_1 = (int)(longlong)param_3;
switchD_1400249e0_caseD_0:
    return;
  case 2:
    *param_1 = (longlong)(param_3 - 9.223372e+18) & (longlong)param_3 >> 0x3f | (longlong)param_3;
    return;
  case 3:
    uVar10 = FUN_140024bb0((uint)param_3);
    *param_1 = uVar10;
    *(undefined4 *)(param_1 + 1) = extraout_XMM0_Dc;
    return;
  case 4:
    uVar10 = FUN_140024bb0((uint)param_3);
    *param_1 = uVar10;
    param_1[1] = extraout_XMM0_Qb;
    return;
  default:
    uVar4 = 0;
    fVar7 = param_3;
    if ((byte)((char)((uint)param_3 >> 0x17) - 1U) < 0xfe) {
      uVar6 = (uint)param_3 >> 0x17 & 0xff;
      uVar4 = 0x96;
      if (0x96 < uVar6) {
        uVar4 = uVar6;
      }
      uVar4 = uVar4 + 0x7fffff6a & 0x7fffffff;
      if (0x96 < uVar6) {
        fVar7 = (float)((uint)param_3 & 0x807fffff | 0x3f000000);
        if (((uint)param_3 & 0x7fffff | 0x3f000000) < 0x7f800000) {
          fVar7 = (float)((uint)param_3 & 0x807fffff | 0x4b000000);
        }
      }
    }
    if (uVar10 == 0) {
      param_1 = (ulonglong *)0x1;
    }
    else {
      uVar6 = (uint)(uVar10 - 4);
      puVar5 = param_1;
      if ((~uVar6 & 0x1c) != 0) {
        uVar9 = (ulonglong)(((uint)(uVar10 - 4 >> 2) & 0x3fffffff) + 1 & 7);
        do {
          *(undefined4 *)puVar5 = 0;
          puVar5 = (ulonglong *)((longlong)puVar5 + 4);
          uVar9 = uVar9 - 1;
        } while (uVar9 != 0);
      }
      if (0x1b < uVar6) {
        do {
          *puVar5 = 0;
          puVar5[1] = 0;
          puVar5[2] = 0;
          puVar5[3] = 0;
          puVar5 = puVar5 + 4;
        } while (puVar5 != (ulonglong *)(uVar10 + (longlong)param_1));
      }
    }
    uVar10 = (ulonglong)(uVar4 >> 3);
    bVar2 = (byte)uVar4 & 7;
    if ((uVar4 & 7) != 0) {
      *(byte *)((longlong)param_1 + uVar10 + 3) =
           (byte)((uint)(int)fVar7 >> (0x18 - bVar2 & 0x1f)) |
           *(byte *)((longlong)param_1 + uVar10 + 3) & -1 << bVar2;
    }
    iVar8 = (int)fVar7 << bVar2;
    *(byte *)((longlong)param_1 + uVar10) =
         (byte)iVar8 | *(byte *)((longlong)param_1 + uVar10) & ~(-1 << bVar2);
    *(short *)((longlong)param_1 + uVar10 + 1) = (short)((uint)iVar8 >> 8);
    return;
  }
}

