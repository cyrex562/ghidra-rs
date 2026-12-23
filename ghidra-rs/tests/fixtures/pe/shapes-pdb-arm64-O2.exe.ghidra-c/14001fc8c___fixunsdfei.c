
/* WARNING: Removing unreachable block (ram,0x00014001fe08) */

undefined1 __fixunsdfei(uchar *param_1,ulong64 param_2,double param_3)

{
  byte *pbVar1;
  uint uVar2;
  ulonglong uVar3;
  int iVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  uchar *puVar9;
  undefined1 auVar10 [16];
  
  uVar2 = 1;
  if ((param_2 != 0) &&
     (uVar7 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar2 = uVar7 & 0x1ffff, (uVar7 & 0x1fff0) != 0)) {
    uVar2 = 0x10;
  }
  uVar7 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar7 = uVar7 + 1;
  }
  uVar2 = (uVar7 + uVar2) - 1 & -uVar2;
  uVar7 = uVar2 >> 2 & 0x3fff;
  if (uVar7 < 2) {
    if (uVar7 == 0) goto LAB_14001fed8;
    if (uVar7 == 1) {
      *(int *)param_1 = (int)param_3;
      goto LAB_14001fed8;
    }
  }
  else {
    if (uVar7 == 4) {
      auVar10 = (undefined1  [16])__fixunsdfti(param_3);
      *(int *)param_1 = auVar10._0_4_;
      *(int *)(param_1 + 0xc) = auVar10._12_4_;
      *(longlong *)(param_1 + 4) = auVar10._4_8_;
      param_1 = auVar10._0_8_;
      goto LAB_14001fed8;
    }
    if (uVar7 == 3) {
      auVar10 = (undefined1  [16])__fixunsdfti(param_3);
      *(int *)param_1 = auVar10._0_4_;
      *(longlong *)(param_1 + 4) = auVar10._4_8_;
      param_1 = auVar10._0_8_;
      goto LAB_14001fed8;
    }
    if (uVar7 == 2) {
      *(longlong *)param_1 = (longlong)param_3;
      goto LAB_14001fed8;
    }
  }
  uVar7 = (uint)((ulonglong)param_3 >> 0x34) & 0x7ff;
  uVar5 = (ulonglong)uVar2 & 0xffff;
  iVar4 = (int)uVar5;
  if (uVar7 - 1 < 0x7fe) {
    uVar2 = uVar7;
    if (uVar7 < 0x434) {
      uVar2 = 0x433;
    }
    uVar3 = (ulonglong)(uVar2 + 0x7ffffbcd & 0x7fffffff);
    if (uVar7 < 0x434) goto LAB_14001fde8;
    uVar8 = (ulonglong)(double)((ulonglong)param_3 & 0x800fffffffffffff | 0x4330000000000000);
    if (iVar4 != 0) goto LAB_14001fdf0;
LAB_14001fe14:
    puVar9 = (uchar *)0x1;
  }
  else {
    uVar3 = 0;
LAB_14001fde8:
    uVar8 = (ulonglong)param_3;
    if (iVar4 == 0) goto LAB_14001fe14;
LAB_14001fdf0:
    uVar6 = 0;
    do {
      puVar9 = param_1 + uVar6;
      puVar9[0] = '\0';
      puVar9[1] = '\0';
      puVar9[2] = '\0';
      puVar9[3] = '\0';
      uVar6 = uVar6 + 4;
      puVar9 = param_1;
    } while (uVar5 != uVar6);
  }
  pbVar1 = puVar9 + (uVar3 >> 3);
  uVar5 = uVar8 << (uVar3 & 7) & 0xffffffffffffff |
          (ulonglong)*pbVar1 & (ulonglong)(uint)~(-1 << (uVar3 & 7));
  uVar2 = (uint)uVar3;
  if ((uVar2 >> 2 & 1) == 0) {
    if ((uVar2 & 7) != 3) {
      uVar5 = uVar5 | (ulonglong)((uint)pbVar1[6] & -2 << (ulonglong)(uVar2 & 7 | 4)) << 0x30;
    }
  }
  else {
    uVar7 = uVar2 + 5 & 7;
    pbVar1[7] = (pbVar1[7] >> (ulonglong)uVar7) << (ulonglong)uVar7 |
                (byte)(uVar8 >> ((ulonglong)(0x35 - (uVar2 + 5 & 7)) & 0x3f));
  }
  *pbVar1 = (byte)uVar5;
  pbVar1[1] = (byte)(uVar5 >> 8);
  pbVar1[2] = (byte)(uVar5 >> 0x10);
  pbVar1[3] = (byte)(uVar5 >> 0x18);
  pbVar1[4] = (byte)(uVar5 >> 0x20);
  pbVar1[5] = (byte)(uVar5 >> 0x28);
  pbVar1[6] = (byte)(uVar5 >> 0x30);
LAB_14001fed8:
  return (char)param_1;
}

