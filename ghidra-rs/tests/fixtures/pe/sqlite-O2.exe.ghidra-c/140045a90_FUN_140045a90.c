
void FUN_140045a90(double *param_1)

{
  double dVar1;
  ushort uVar2;
  uint uVar3;
  ulonglong uVar4;
  double local_18;
  
  uVar2 = *(ushort *)(param_1 + 1);
  if ((uVar2 & 0x2d) != 0) goto LAB_140045b43;
  uVar3 = FUN_140033c30((byte *)param_1[2],param_1,*(uint *)((longlong)param_1 + 0xc),
                        *(byte *)((longlong)param_1 + 10));
  if ((uVar3 < 2) &&
     (uVar4 = FUN_1400341c0((byte *)param_1[2],(longlong *)&local_18,
                            *(uint *)((longlong)param_1 + 0xc),*(byte *)((longlong)param_1 + 10)),
     (int)uVar4 < 2)) {
LAB_140045b2d:
    *param_1 = local_18;
    uVar2 = 4;
  }
  else {
    dVar1 = *param_1;
    local_18 = (double)(longlong)dVar1;
    if (((dVar1 == 0.0) && (!NAN(dVar1))) ||
       ((uVar2 = 8, 0xffe < (uint)((ulonglong)((longlong)local_18 + -0x8000000000000) >> 0x34) &&
        (dVar1 == (double)(longlong)local_18)))) goto LAB_140045b2d;
  }
  uVar2 = uVar2 | *(ushort *)(param_1 + 1) & 0x3e40;
LAB_140045b43:
  *(ushort *)(param_1 + 1) = uVar2 & 0xbfed;
  return;
}

