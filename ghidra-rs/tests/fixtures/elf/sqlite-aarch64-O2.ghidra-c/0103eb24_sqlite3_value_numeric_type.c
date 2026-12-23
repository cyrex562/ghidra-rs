
undefined1 sqlite3_value_numeric_type(double *param_1)

{
  undefined4 uVar1;
  undefined1 uVar2;
  ushort uVar3;
  int iVar4;
  double dVar5;
  ulong uVar6;
  double dVar7;
  uint uVar8;
  ulong uVar9;
  double local_48;
  
  uVar3 = *(ushort *)(param_1 + 1);
  uVar8 = (uint)uVar3;
  uVar9 = (ulong)uVar3 & 0x3f;
  if ((1L << ((ulong)uVar3 & 0x3f) & 0x4000400040004U) == 0) goto LAB_0103ebfc;
  uVar2 = *(undefined1 *)((long)param_1 + 10);
  dVar7 = param_1[2];
  uVar1 = *(undefined4 *)((long)param_1 + 0xc);
  iVar4 = sqlite3AtoF(dVar7,&local_48,uVar1,uVar2);
  if (iVar4 < 1) goto LAB_0103ebfc;
  if (iVar4 == 1) {
    dVar5 = (double)(long)local_48;
    if ((local_48 == 0.0) ||
       ((0xffe < (long)dVar5 + 0xfff8000000000000U >> 0x34 && (local_48 == (double)(long)dVar5)))) {
      *param_1 = dVar5;
      uVar6 = (ulong)(uVar3 | 4);
    }
    else {
      iVar4 = sqlite3Atoi64(dVar7,param_1,uVar1,uVar2);
      uVar8 = (uint)*(ushort *)(param_1 + 1);
      if (iVar4 != 0) goto LAB_0103ebe4;
      uVar6 = (ulong)(uVar8 | 4);
    }
  }
  else {
LAB_0103ebe4:
    uVar6 = (ulong)(uVar8 | 8);
    *param_1 = local_48;
  }
  uVar9 = uVar6 & 0x3d;
  *(ushort *)(param_1 + 1) = (ushort)uVar6 & 0xfffd;
LAB_0103ebfc:
  return sqlite3_value_type_aType[uVar9];
}

