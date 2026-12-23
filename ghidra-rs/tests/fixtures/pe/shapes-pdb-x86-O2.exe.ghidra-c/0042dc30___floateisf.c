
float __cdecl __floateisf(uchar *param_1,uint param_2)

{
  short sVar1;
  uint3 uVar2;
  undefined1 auVar3 [16];
  uint uVar4;
  byte bVar5;
  ushort uVar6;
  float fVar7;
  int *piVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  float fVar13;
  uint in_stack_ffffffd4;
  
  if (param_2 == 0) {
    uVar4 = 1;
  }
  else {
    uVar6 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar5 = 0x1f;
    if (uVar6 != 0) {
      bVar5 = (byte)sVar1;
    }
    uVar9 = 1 << (0x10 - (bVar5 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar4 = 8;
    if (uVar9 < 8) {
      uVar4 = uVar9;
    }
  }
  uVar9 = -uVar4 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   - 1) + uVar4;
  fVar7 = (float)(uVar9 & 0xffff);
  uVar4 = (uint)fVar7 >> 2;
  fVar13 = 0.0;
  switch(uVar4) {
  case 0:
    break;
  case 1:
    fVar13 = (float)*(int *)param_1;
    break;
  case 2:
    fVar13 = (float)*(longlong *)param_1;
    break;
  case 3:
    auVar3._12_4_ = *(int *)(param_1 + 8) >> 0x1f;
    auVar3._0_12_ = *(undefined1 (*) [12])param_1;
    fVar13 = __floattisf((ulong128)auVar3);
    break;
  case 4:
    fVar13 = __floattisf((ulong128)*(undefined1 (*) [16])param_1);
    break;
  default:
    iVar10 = 0;
    if (fVar7 != 0.0) {
      iVar10 = 0;
      in_stack_ffffffd4 = *(int *)(param_1 + uVar4 * 4 + -4) >> 0x1f;
      do {
        uVar4 = uVar4 - 1;
        uVar11 = *(uint *)(param_1 + uVar4 * 4) ^ in_stack_ffffffd4;
        uVar12 = 0x1f;
        if (uVar11 != 0) {
          for (; uVar11 >> uVar12 == 0; uVar12 = uVar12 - 1) {
          }
        }
        if (uVar11 == 0) {
          uVar12 = 0x3f;
        }
        iVar10 = (uVar12 ^ 0x1f) + iVar10;
      } while ((*(uint *)(param_1 + uVar4 * 4) == in_stack_ffffffd4) && (uVar4 != 0));
    }
    uVar4 = ((int)fVar7 * 8 + 1) - iVar10;
    uVar12 = uVar4 - 0x1b;
    if (uVar4 < 0x1b) {
      uVar12 = 0;
    }
    uVar4 = uVar12 >> 5;
    bVar5 = (byte)uVar12;
    if (uVar4 != 0) {
      iVar10 = uVar4 * 4;
      piVar8 = (int *)param_1;
      do {
        if (*piVar8 != 0) {
          uVar2 = 1;
          goto LAB_0042ddc5;
        }
        piVar8 = piVar8 + 1;
        iVar10 = iVar10 + -4;
      } while (iVar10 != 0);
    }
    uVar2 = (uint3)((*(uint *)(param_1 + uVar4 * 4) & ~(-1 << (bVar5 & 0x1f))) != 0);
LAB_0042ddc5:
    if ((short)uVar9 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar4 = CONCAT31(uVar2,bVar5) & 0xffffff07;
    uVar9 = *(uint *)(param_1 + (uVar12 >> 3)) >> (byte)uVar4;
    if (5 < (byte)uVar4) {
      bVar5 = 0x1b - (bVar5 + 3 & 7);
      uVar4 = CONCAT31((int3)(uVar4 >> 8),bVar5);
      uVar9 = uVar9 | (uint)param_1[(uVar12 >> 3) + 4] << (bVar5 & 0x1f);
    }
    fVar13 = (float)((int)((uVar4 >> 8 | uVar9) << 5) >> 5);
    ldexp__func_86(fVar7,in_stack_ffffffd4);
    return fVar13;
  }
  return fVar13;
}

