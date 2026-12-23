
double __cdecl __floateidf(uchar *param_1,uint param_2)

{
  int iVar1;
  short sVar2;
  uint3 uVar3;
  undefined1 auVar4 [16];
  uint uVar5;
  sbyte sVar6;
  ushort uVar7;
  uint uVar8;
  byte bVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int *piVar14;
  double dVar15;
  double in_stack_ffffffa0;
  
  if (param_2 == 0) {
    uVar5 = 1;
  }
  else {
    uVar7 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar7 != 0) {
      for (; uVar7 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar9 = 0x1f;
    if (uVar7 != 0) {
      bVar9 = (byte)sVar2;
    }
    uVar10 = 1 << (0x10 - (bVar9 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar5 = 8;
    if (uVar10 < 8) {
      uVar5 = uVar10;
    }
  }
  uVar10 = -uVar5 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                    - 1) + uVar5;
  uVar8 = uVar10 & 0xffff;
  uVar5 = uVar8 >> 2;
  dVar15 = 0.0;
  switch(uVar5) {
  case 0:
    break;
  case 1:
    dVar15 = (double)*(int *)param_1;
    break;
  case 2:
    dVar15 = (double)*(longlong *)param_1;
    break;
  case 3:
    auVar4._12_4_ = *(int *)(param_1 + 8) >> 0x1f;
    auVar4._0_12_ = *(undefined1 (*) [12])param_1;
    dVar15 = __floattidf((ulong128)auVar4);
    break;
  case 4:
    dVar15 = __floattidf((ulong128)*(undefined1 (*) [16])param_1);
    break;
  default:
    iVar11 = 0;
    if (uVar8 != 0) {
      iVar11 = 0;
      iVar1 = uVar5 * 4;
      do {
        uVar5 = uVar5 - 1;
        uVar12 = *(uint *)(param_1 + uVar5 * 4) ^ *(int *)(param_1 + iVar1 + -4) >> 0x1f;
        uVar13 = 0x1f;
        if (uVar12 != 0) {
          for (; uVar12 >> uVar13 == 0; uVar13 = uVar13 - 1) {
          }
        }
        if (uVar12 == 0) {
          uVar13 = 0x3f;
        }
        iVar11 = (uVar13 ^ 0x1f) + iVar11;
      } while ((*(uint *)(param_1 + uVar5 * 4) == *(int *)(param_1 + iVar1 + -4) >> 0x1f) &&
              (uVar5 != 0));
    }
    uVar5 = (uVar8 * 8 + 1) - iVar11;
    uVar13 = uVar5 - 0x38;
    if (uVar5 < 0x38) {
      uVar13 = 0;
    }
    uVar5 = uVar13 >> 5;
    if (uVar5 != 0) {
      iVar11 = uVar5 * 4;
      piVar14 = (int *)param_1;
      do {
        if (*piVar14 != 0) {
          uVar3 = 1;
          goto LAB_0042d896;
        }
        piVar14 = piVar14 + 1;
        iVar11 = iVar11 + -4;
      } while (iVar11 != 0);
    }
    uVar3 = (uint3)((*(uint *)(param_1 + uVar5 * 4) & ~(-1 << ((byte)uVar13 & 0x1f))) != 0);
LAB_0042d896:
    if ((short)uVar10 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar10 = uVar13 >> 3;
    uVar5 = CONCAT31(uVar3,(byte)uVar13) & 0xffffff07;
    sVar6 = (sbyte)uVar5;
    uVar12 = (uint)(uint3)(CONCAT21(*(undefined2 *)(param_1 + uVar10 + 5),param_1[uVar10 + 4]) >>
                          sVar6);
    if ((uVar13 & 7) != 0) {
      uVar5 = CONCAT31((int3)(uVar5 >> 8),0x38U - sVar6);
      uVar12 = uVar12 | (uint)param_1[uVar10 + 7] << (0x38U - sVar6 & 0x1f);
    }
    dVar15 = (double)CONCAT44((int)(uVar12 << 8) >> 8,
                              *(uint *)(param_1 + uVar10) >> sVar6 |
                              (uint)CONCAT21(*(undefined2 *)(param_1 + uVar10 + 5),
                                             param_1[uVar10 + 4]) << 0x20 - sVar6 | uVar5 >> 8);
    ldexp__func_38(in_stack_ffffffa0,uVar8);
    return dVar15;
  }
  return dVar15;
}

