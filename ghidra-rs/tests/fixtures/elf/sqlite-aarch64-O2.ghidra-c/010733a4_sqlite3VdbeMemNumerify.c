
void sqlite3VdbeMemNumerify(double *param_1)

{
  uint uVar1;
  int iVar2;
  ushort uVar3;
  double dVar4;
  double local_8;
  
  uVar3 = *(ushort *)(param_1 + 1);
  if ((uVar3 & 0x2d) != 0) goto LAB_01073458;
  uVar1 = sqlite3AtoF(param_1[2],param_1,*(undefined4 *)((long)param_1 + 0xc),
                      *(undefined1 *)((long)param_1 + 10));
  if ((uVar1 < 2) &&
     (iVar2 = sqlite3Atoi64(param_1[2],&local_8,*(undefined4 *)((long)param_1 + 0xc),
                            *(undefined1 *)((long)param_1 + 10)), iVar2 < 2)) {
LAB_01073440:
    uVar3 = 4;
    *param_1 = local_8;
  }
  else {
    dVar4 = *param_1;
    local_8 = (double)(long)dVar4;
    if ((dVar4 == 0.0) ||
       ((uVar3 = 8, 0xffe < (long)local_8 + 0xfff8000000000000U >> 0x34 &&
        (dVar4 == (double)(long)local_8)))) goto LAB_01073440;
  }
  uVar3 = *(ushort *)(param_1 + 1) & 0x3e40 | uVar3;
LAB_01073458:
  *(ushort *)(param_1 + 1) = uVar3 & 0xbfed;
  return;
}

