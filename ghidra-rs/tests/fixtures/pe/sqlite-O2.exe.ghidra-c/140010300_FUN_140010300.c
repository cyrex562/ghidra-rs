
void FUN_140010300(double *param_1,int param_2)

{
  byte bVar1;
  uint uVar2;
  undefined4 uVar3;
  byte *pbVar4;
  int iVar5;
  double dVar6;
  ulonglong uVar7;
  ushort uVar8;
  double local_50 [4];
  
  bVar1 = *(byte *)((longlong)param_1 + 10);
  pbVar4 = (byte *)param_1[2];
  uVar2 = *(uint *)((longlong)param_1 + 0xc);
  iVar5 = FUN_140033c30(pbVar4,local_50,uVar2,bVar1);
  if (iVar5 < 1) {
    return;
  }
  if (iVar5 == 1) {
    dVar6 = (double)(longlong)local_50[0];
    if (((local_50[0] == 0.0) && (!NAN(local_50[0]))) ||
       ((0xffe < (uint)((ulonglong)((longlong)dVar6 + -0x8000000000000) >> 0x34) &&
        (local_50[0] == (double)(longlong)dVar6)))) {
      *param_1 = dVar6;
    }
    else {
      uVar7 = FUN_1400341c0(pbVar4,(longlong *)param_1,uVar2,bVar1);
      if ((int)uVar7 != 0) goto LAB_1400103ac;
    }
    uVar8 = (ushort)*(undefined4 *)(param_1 + 1) | 4;
  }
  else {
LAB_1400103ac:
    *param_1 = local_50[0];
    uVar3 = *(undefined4 *)(param_1 + 1);
    uVar8 = (ushort)uVar3 | 8;
    if ((param_2 != 0) &&
       (dVar6 = (double)FUN_140034140(local_50[0]),
       (longlong)dVar6 + 0x7fffffffffffffffU < 0xfffffffffffffffe &&
       local_50[0] == (double)(longlong)dVar6)) {
      *param_1 = dVar6;
      uVar8 = (ushort)uVar3 & 0x3e40 | 4;
    }
  }
  *(ushort *)(param_1 + 1) = uVar8 & 0xfffd;
  return;
}

