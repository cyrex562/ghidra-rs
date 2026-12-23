
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

float2 __cdecl __floatuneihf(uchar *param_1,uint param_2)

{
  uint uVar1;
  short sVar2;
  undefined1 auVar3 [16];
  ushort uVar4;
  float2 fVar5;
  uint uVar6;
  undefined4 uVar7;
  char cVar9;
  undefined4 uVar8;
  undefined4 uVar10;
  byte bVar11;
  uint *puVar12;
  uint uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  int *piVar17;
  float fVar18;
  int in_stack_ffffffc4;
  undefined4 uVar19;
  bool local_29;
  
  if (param_2 == 0) {
    uVar6 = 1;
  }
  else {
    uVar4 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar4 != 0) {
      for (; uVar4 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    bVar11 = 0x1f;
    if (uVar4 != 0) {
      bVar11 = (byte)sVar2;
    }
    uVar13 = 1 << (0x10 - (bVar11 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar6 = 8;
    if (uVar13 < 8) {
      uVar6 = uVar13;
    }
  }
  uVar13 = -uVar6 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                    - 1) + uVar6;
  uVar6 = uVar13 & 0xffff;
  uVar14 = uVar6 >> 2;
  switch(uVar14) {
  case 0:
    goto switchD_0042c620_caseD_0;
  case 1:
    fVar18 = (float)((double)((ulonglong)*(uint *)param_1 | (ulonglong)DAT_00438d20) -
                    4503599627370496.0);
    break;
  case 2:
    fVar18 = (float)*(longlong *)param_1 +
             *(float *)(&DAT_00438d10 + (*(int *)(param_1 + 4) >> 0x1f) * -4);
    break;
  case 3:
    uVar7 = *(undefined4 *)param_1;
    uVar8 = *(undefined4 *)(param_1 + 4);
    uVar10 = *(undefined4 *)(param_1 + 8);
    uVar19 = 0;
    goto LAB_0042c6a9;
  case 4:
    uVar7 = *(undefined4 *)param_1;
    uVar8 = *(undefined4 *)(param_1 + 4);
    uVar10 = *(undefined4 *)(param_1 + 8);
    uVar19 = *(undefined4 *)(param_1 + 0xc);
LAB_0042c6a9:
    auVar3._4_4_ = uVar8;
    auVar3._0_4_ = uVar7;
    auVar3._8_4_ = uVar10;
    auVar3._12_4_ = uVar19;
    fVar5 = __floatuntihf((ulong128)auVar3);
    uVar6 = (uint)(ushort)fVar5;
    goto switchD_0042c620_caseD_0;
  default:
    iVar15 = 0;
    if (uVar6 != 0) {
      iVar15 = 0;
      puVar12 = (uint *)(param_1 + (uVar6 - 4));
      do {
        uVar14 = uVar14 - 1;
        uVar1 = *puVar12;
        uVar16 = 0x1f;
        if (uVar1 != 0) {
          for (; uVar1 >> uVar16 == 0; uVar16 = uVar16 - 1) {
          }
        }
        if (uVar1 == 0) {
          uVar16 = 0x3f;
        }
        iVar15 = (uVar16 ^ 0x1f) + iVar15;
      } while ((uVar1 == 0) && (puVar12 = puVar12 + -1, uVar14 != 0));
    }
    uVar6 = uVar6 * 8 - iVar15;
    uVar14 = uVar6 - 0xd;
    if (uVar6 < 0xd) {
      uVar14 = 0;
    }
    uVar6 = uVar14 >> 5;
    bVar11 = (byte)uVar14;
    if (uVar6 != 0) {
      iVar15 = uVar6 * 4;
      piVar17 = (int *)param_1;
      do {
        if (*piVar17 != 0) {
          local_29 = true;
          goto LAB_0042c75d;
        }
        piVar17 = piVar17 + 1;
        iVar15 = iVar15 + -4;
      } while (iVar15 != 0);
    }
    local_29 = (*(uint *)(param_1 + uVar6 * 4) & ~(-1 << (bVar11 & 0x1f))) != 0;
LAB_0042c75d:
    if ((short)uVar13 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar6 = CONCAT11(bVar11 << 5,bVar11) & 0xffffff07;
    cVar9 = (char)(uVar6 >> 8) >> 5;
    uVar6 = (uint)(*(ushort *)(param_1 + (uVar14 >> 3)) >> (sbyte)uVar6);
    if (cVar9 < '\0') {
      uVar6 = (uint)param_1[(uVar14 >> 3) + 2] << (0xd - (cVar9 + 5U & 7) & 0x1f) | uVar6;
    }
    fVar18 = (float)(uVar6 & 0x1fff | (uint)local_29);
    __truncsfhf2(fVar18);
    fVar5 = ldexp__func_90(SUB42(fVar18,0),in_stack_ffffffc4);
    uVar6 = (uint)(ushort)fVar5;
    goto switchD_0042c620_caseD_0;
  }
  fVar5 = __truncsfhf2(fVar18);
  uVar6 = (uint)(ushort)fVar5;
switchD_0042c620_caseD_0:
  return (float2)uVar6;
}

