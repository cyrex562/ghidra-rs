
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

float __cdecl __floatuneisf(uchar *param_1,uint param_2)

{
  short sVar1;
  undefined1 auVar2 [16];
  uint uVar3;
  uint uVar4;
  ushort uVar5;
  uint uVar6;
  byte bVar7;
  uint *puVar8;
  int *piVar9;
  uint uVar10;
  int iVar11;
  uint uVar12;
  bool bVar13;
  float fVar14;
  float in_stack_ffffffc0;
  
  if (param_2 == 0) {
    uVar3 = 1;
  }
  else {
    uVar5 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar5 != 0) {
      for (; uVar5 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar7 = 0x1f;
    if (uVar5 != 0) {
      bVar7 = (byte)sVar1;
    }
    uVar10 = 1 << (0x10 - (bVar7 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar3 = 8;
    if (uVar10 < 8) {
      uVar3 = uVar10;
    }
  }
  uVar10 = -uVar3 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                    - 1) + uVar3;
  uVar6 = uVar10 & 0xffff;
  uVar3 = uVar6 >> 2;
  fVar14 = 0.0;
  switch(uVar3) {
  case 0:
    break;
  case 1:
    fVar14 = (float)((double)((ulonglong)*(uint *)param_1 | (ulonglong)DAT_00438cf0) -
                    4503599627370496.0);
    break;
  case 2:
    fVar14 = (float)*(longlong *)param_1 +
             *(float *)(&DAT_00438ce0 + (*(int *)(param_1 + 4) >> 0x1f) * -4);
    break;
  case 3:
    auVar2._12_4_ = 0;
    auVar2._0_12_ = *(undefined1 (*) [12])param_1;
    fVar14 = __floatuntisf((ulong128)auVar2);
    break;
  case 4:
    fVar14 = __floatuntisf((ulong128)*(undefined1 (*) [16])param_1);
    break;
  default:
    iVar11 = 0;
    if (uVar6 != 0) {
      iVar11 = 0;
      puVar8 = (uint *)(param_1 + (uVar6 - 4));
      do {
        uVar3 = uVar3 - 1;
        uVar4 = *puVar8;
        uVar12 = 0x1f;
        if (uVar4 != 0) {
          for (; uVar4 >> uVar12 == 0; uVar12 = uVar12 - 1) {
          }
        }
        if (uVar4 == 0) {
          uVar12 = 0x3f;
        }
        iVar11 = (uVar12 ^ 0x1f) + iVar11;
      } while ((uVar4 == 0) && (puVar8 = puVar8 + -1, uVar3 != 0));
    }
    uVar3 = uVar6 * 8 - iVar11;
    uVar4 = uVar3 - 0x1a;
    if (uVar3 < 0x1a) {
      uVar4 = 0;
    }
    uVar3 = uVar4 >> 5;
    if (uVar3 != 0) {
      iVar11 = uVar3 * 4;
      piVar9 = (int *)param_1;
      do {
        if (*piVar9 != 0) {
          bVar13 = true;
          goto LAB_0042c2e6;
        }
        piVar9 = piVar9 + 1;
        iVar11 = iVar11 + -4;
      } while (iVar11 != 0);
    }
    bVar13 = (*(uint *)(param_1 + uVar3 * 4) & ~(-1 << ((byte)uVar4 & 0x1f))) != 0;
LAB_0042c2e6:
    if ((short)uVar10 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar3 = *(uint *)(param_1 + (uVar4 >> 3)) >> (sbyte)(uVar4 & 7);
    if ((uVar4 & 7) == 7) {
      uVar3 = uVar3 | (uint)param_1[(uVar4 >> 3) + 4] << 0x19;
    }
    fVar14 = (float)((uint)bVar13 | uVar3 & 0x3ffffff);
    ldexp__func_86(in_stack_ffffffc0,uVar6);
    return fVar14;
  }
                    /* WARNING: Read-only address (ram,0x00438cf0) is written */
  return fVar14;
}

