
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double __cdecl __floatuneidf(uchar *param_1,uint param_2)

{
  short sVar1;
  uint3 uVar2;
  undefined1 auVar3 [16];
  byte bVar4;
  uint uVar5;
  byte bVar6;
  ushort uVar7;
  uint uVar8;
  uint *puVar9;
  int *piVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  double dVar15;
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined4 in_stack_ffffffc0;
  int in_stack_ffffffc8;
  
  if (param_2 == 0) {
    uVar5 = 1;
  }
  else {
    uVar7 = (short)((param_2 + 7 & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar7 != 0) {
      for (; uVar7 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    bVar4 = 0x1f;
    if (uVar7 != 0) {
      bVar4 = (byte)sVar1;
    }
    uVar11 = 1 << (0x10 - (bVar4 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar5 = 8;
    if (uVar11 < 8) {
      uVar5 = uVar11;
    }
  }
  uVar11 = -uVar5 & ((ushort)(((short)((param_2 & 0xffff) >> 3) + 1) - (ushort)((param_2 & 7) == 0))
                    - 1) + uVar5;
  uVar8 = uVar11 & 0xffff;
  uVar5 = uVar8 >> 2;
  dVar15 = 0.0;
  switch(uVar5) {
  case 0:
    break;
  case 1:
    dVar15 = (double)((ulonglong)*(uint *)param_1 | (ulonglong)DAT_00438cc0) - 4503599627370496.0;
    break;
  case 2:
    auVar16._0_8_ = (double)CONCAT44(0x43300000,(int)*(undefined8 *)param_1);
    auVar16._8_4_ = (int)((ulonglong)*(undefined8 *)param_1 >> 0x20);
    auVar16._12_4_ = 0x45300000;
    dVar15 = (auVar16._8_8_ - 1.9342813113834067e+25) + (auVar16._0_8_ - 4503599627370496.0);
    break;
  case 3:
    auVar3._12_4_ = 0;
    auVar3._0_12_ = *(undefined1 (*) [12])param_1;
    dVar15 = __floatuntidf((ulong128)auVar3);
    break;
  case 4:
    dVar15 = __floatuntidf((ulong128)*(undefined1 (*) [16])param_1);
    break;
  default:
    iVar13 = 0;
    if (uVar8 != 0) {
      iVar13 = 0;
      puVar9 = (uint *)(param_1 + (uVar8 - 4));
      do {
        uVar5 = uVar5 - 1;
        uVar12 = *puVar9;
        uVar14 = 0x1f;
        if (uVar12 != 0) {
          for (; uVar12 >> uVar14 == 0; uVar14 = uVar14 - 1) {
          }
        }
        if (uVar12 == 0) {
          uVar14 = 0x3f;
        }
        iVar13 = (uVar14 ^ 0x1f) + iVar13;
      } while ((uVar12 == 0) && (puVar9 = puVar9 + -1, uVar5 != 0));
    }
    uVar5 = uVar8 * 8 - iVar13;
    uVar8 = uVar5 - 0x37;
    if (uVar5 < 0x37) {
      uVar8 = 0;
    }
    uVar5 = uVar8 >> 5;
    bVar4 = (byte)uVar8;
    if (uVar5 != 0) {
      iVar13 = uVar5 * 4;
      piVar10 = (int *)param_1;
      do {
        if (*piVar10 != 0) {
          uVar2 = 1;
          goto LAB_0042bdd6;
        }
        piVar10 = piVar10 + 1;
        iVar13 = iVar13 + -4;
      } while (iVar13 != 0);
    }
    uVar2 = (uint3)((*(uint *)(param_1 + uVar5 * 4) & ~(-1 << (bVar4 & 0x1f))) != 0);
LAB_0042bdd6:
    if ((short)uVar11 == 0) {
      param_1 = (uchar *)0x1;
    }
    uVar8 = uVar8 >> 3;
    uVar5 = CONCAT31(uVar2,bVar4) & 0xffffff07;
    bVar6 = (byte)uVar5;
    uVar12 = (uint)(uint3)(CONCAT21(*(undefined2 *)(param_1 + uVar8 + 5),param_1[uVar8 + 4]) >>
                          bVar6);
    if (1 < bVar6) {
      uVar5 = CONCAT31((int3)(uVar5 >> 8),-bVar4) & 0xffffff17 | 0x10;
      uVar12 = uVar12 | (uint)param_1[uVar8 + 7] << (sbyte)uVar5;
    }
    auVar17._0_8_ =
         CONCAT44(uVar12,*(uint *)(param_1 + uVar8) >> bVar6 |
                         (uint)CONCAT21(*(undefined2 *)(param_1 + uVar8 + 5),param_1[uVar8 + 4]) <<
                         0x20 - bVar6 | uVar5 >> 8) & 0x7fffffffffffff;
    auVar17._8_4_ = (int)(auVar17._0_8_ >> 0x20);
    auVar17._12_4_ = 0x45300000;
    dVar15 = (auVar17._8_8_ - 1.9342813113834067e+25) +
             ((double)CONCAT44(0x43300000,(int)auVar17._0_8_) - 4503599627370496.0);
    ldexp__func_38((double)(CONCAT44(uVar11,in_stack_ffffffc0) & 0xffffffffffff),in_stack_ffffffc8);
    return dVar15;
  }
                    /* WARNING: Read-only address (ram,0x00438cc0) is written */
  return dVar15;
}

