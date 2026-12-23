
float2 __cdecl __floateihf(uchar *param_1,uint param_2)

{
  short sVar1;
  uint3 uVar2;
  undefined1 auVar3 [16];
  ushort uVar4;
  float2 fVar5;
  int iVar6;
  byte bVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  int *piVar14;
  float fVar15;
  undefined2 uVar16;
  undefined2 uVar17;
  int in_stack_ffffffc4;
  undefined4 uVar18;
  
  if (param_2 == 0) {
    uVar8 = 1;
  }
  else {
    uVar4 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar7 = 0x1f;
    if (uVar4 != 0) {
      bVar7 = (byte)sVar1;
    }
    uVar9 = 1 << (0x10 - (bVar7 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar8 = 8;
    if (uVar9 < 8) {
      uVar8 = uVar9;
    }
  }
  uVar8 = -uVar8 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                   - 1) + uVar8;
  uVar9 = uVar8 & 0xffff;
  uVar10 = uVar9 >> 2;
  switch(uVar10) {
  case 0:
    goto switchD_0042e18c_caseD_0;
  case 1:
    fVar15 = (float)*(int *)param_1;
    break;
  case 2:
    fVar15 = (float)*(longlong *)param_1;
    break;
  case 3:
    uVar18 = *(undefined4 *)(param_1 + 4);
    iVar11 = *(int *)(param_1 + 8);
    iVar6 = iVar11 >> 0x1f;
    uVar16 = (undefined2)*(undefined4 *)param_1;
    uVar17 = (undefined2)((uint)*(undefined4 *)param_1 >> 0x10);
    goto LAB_0042e1f8;
  case 4:
    uVar18 = *(undefined4 *)(param_1 + 4);
    iVar11 = *(int *)(param_1 + 8);
    iVar6 = *(int *)(param_1 + 0xc);
    uVar16 = (undefined2)*(undefined4 *)param_1;
    uVar17 = (undefined2)((uint)*(undefined4 *)param_1 >> 0x10);
LAB_0042e1f8:
    auVar3._2_2_ = uVar17;
    auVar3._0_2_ = uVar16;
    auVar3._4_4_ = uVar18;
    auVar3._8_4_ = iVar11;
    auVar3._12_4_ = iVar6;
    fVar5 = __floattihf((ulong128)auVar3);
    param_1 = (uchar *)(uint)(ushort)fVar5;
    goto switchD_0042e18c_caseD_0;
  default:
    iVar11 = 0;
    if (uVar9 != 0) {
      iVar11 = 0;
      iVar6 = uVar10 * 4;
      do {
        uVar10 = uVar10 - 1;
        uVar12 = *(uint *)(param_1 + uVar10 * 4) ^ *(int *)(param_1 + iVar6 + -4) >> 0x1f;
        uVar13 = 0x1f;
        if (uVar12 != 0) {
          for (; uVar12 >> uVar13 == 0; uVar13 = uVar13 - 1) {
          }
        }
        if (uVar12 == 0) {
          uVar13 = 0x3f;
        }
        iVar11 = (uVar13 ^ 0x1f) + iVar11;
      } while ((*(uint *)(param_1 + uVar10 * 4) == *(int *)(param_1 + iVar6 + -4) >> 0x1f) &&
              (uVar10 != 0));
    }
    uVar9 = (uVar9 * 8 + 1) - iVar11;
    uVar10 = uVar9 - 0xe;
    if (uVar9 < 0xe) {
      uVar10 = 0;
    }
    uVar9 = uVar10 >> 5;
    bVar7 = (byte)uVar10;
    if (uVar9 != 0) {
      iVar11 = uVar9 * 4;
      piVar14 = (int *)param_1;
      do {
        if (*piVar14 != 0) {
          uVar2 = 1;
          goto LAB_0042e2a6;
        }
        piVar14 = piVar14 + 1;
        iVar11 = iVar11 + -4;
      } while (iVar11 != 0);
    }
    uVar2 = (uint3)((*(uint *)(param_1 + uVar9 * 4) & ~(-1 << (bVar7 & 0x1f))) != 0);
LAB_0042e2a6:
    if ((short)uVar8 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar9 = CONCAT31(uVar2,bVar7) & 0xffffff07;
    uVar8 = (uint)(*(ushort *)(param_1 + (uVar10 >> 3)) >> (byte)uVar9);
    if (2 < (byte)uVar9) {
      bVar7 = 0xe - (bVar7 + 6 & 7);
      uVar9 = (uint)CONCAT11((char)(uVar9 >> 8),bVar7);
      uVar8 = (uint)param_1[(uVar10 >> 3) + 2] << (bVar7 & 0x1f) | uVar8;
    }
    fVar15 = (float)((int)(short)((uVar8 | uVar9 >> 8) << 2) >> 2);
    fVar5 = SUB42(fVar15,0);
    __truncsfhf2(fVar15);
    fVar5 = ldexp__func_90(fVar5,in_stack_ffffffc4);
    param_1 = (uchar *)(uint)(ushort)fVar5;
    goto switchD_0042e18c_caseD_0;
  }
  fVar5 = __truncsfhf2(fVar15);
  param_1 = (uchar *)(uint)(ushort)fVar5;
switchD_0042e18c_caseD_0:
  return SUB42(param_1,0);
}

