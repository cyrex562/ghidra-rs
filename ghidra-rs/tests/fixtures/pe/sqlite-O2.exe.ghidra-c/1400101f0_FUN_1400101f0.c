
undefined1 FUN_1400101f0(double *param_1)

{
  byte bVar1;
  ushort uVar2;
  uint uVar3;
  byte *pbVar4;
  int iVar5;
  double dVar6;
  ulonglong uVar7;
  uint uVar8;
  double local_50 [3];
  
  uVar2 = *(ushort *)(param_1 + 1);
  uVar8 = (uint)uVar2;
  uVar7 = (ulonglong)(uVar2 & 0x3f);
  if ((0x4000400040004U >> uVar7 & 1) == 0) goto LAB_1400102d9;
  bVar1 = *(byte *)((longlong)param_1 + 10);
  pbVar4 = (byte *)param_1[2];
  uVar3 = *(uint *)((longlong)param_1 + 0xc);
  iVar5 = FUN_140033c30(pbVar4,local_50,uVar3,bVar1);
  if (iVar5 < 1) goto LAB_1400102d9;
  if (iVar5 == 1) {
    dVar6 = (double)(longlong)local_50[0];
    if (((local_50[0] == 0.0) && (!NAN(local_50[0]))) ||
       ((0xffe < (uint)((ulonglong)((longlong)dVar6 + -0x8000000000000) >> 0x34) &&
        (local_50[0] == (double)(longlong)dVar6)))) {
      *param_1 = dVar6;
      uVar8 = uVar2 | 4;
    }
    else {
      uVar7 = FUN_1400341c0(pbVar4,(longlong *)param_1,uVar3,bVar1);
      uVar8 = (uint)*(ushort *)(param_1 + 1);
      if ((int)uVar7 != 0) goto LAB_1400102be;
      uVar8 = uVar8 | 4;
    }
  }
  else {
LAB_1400102be:
    *param_1 = local_50[0];
    uVar8 = uVar8 | 8;
  }
  *(ushort *)(param_1 + 1) = (ushort)uVar8 & 0xfffd;
  uVar7 = (ulonglong)(uVar8 & 0x3d);
LAB_1400102d9:
  return (&DAT_1400fd450)[uVar7];
}

