
void applyNumericAffinity(double *param_1,int param_2)

{
  undefined4 uVar1;
  undefined1 uVar2;
  ushort uVar3;
  int iVar4;
  ushort uVar5;
  double dVar6;
  double dVar7;
  double local_48;
  
  uVar2 = *(undefined1 *)((long)param_1 + 10);
  dVar7 = param_1[2];
  uVar1 = *(undefined4 *)((long)param_1 + 0xc);
  iVar4 = sqlite3AtoF(dVar7,&local_48,uVar1,uVar2);
  if (iVar4 < 1) {
    return;
  }
  if (iVar4 == 1) {
    dVar6 = (double)(long)local_48;
    if ((local_48 == 0.0) ||
       ((0xffe < (long)dVar6 + 0xfff8000000000000U >> 0x34 && (local_48 == (double)(long)dVar6)))) {
      *param_1 = dVar6;
      uVar5 = *(ushort *)(param_1 + 1);
    }
    else {
      iVar4 = sqlite3Atoi64(dVar7,param_1,uVar1,uVar2);
      if (iVar4 != 0) goto LAB_0103ecd4;
      uVar5 = *(ushort *)(param_1 + 1);
    }
  }
  else {
LAB_0103ecd4:
    uVar3 = *(ushort *)(param_1 + 1);
    *param_1 = local_48;
    uVar5 = uVar3 | 8;
    if (((param_2 == 0) ||
        (dVar7 = (double)doubleToInt64(local_48), local_48 != (double)(long)dVar7)) ||
       (0xfffffffffffffffc < (long)dVar7 + 0x7fffffffffffffffU && dVar7 != NAN)) goto LAB_0103ed18;
    *param_1 = dVar7;
    uVar5 = uVar3 & 0x3e40;
  }
  uVar5 = uVar5 | 4;
LAB_0103ed18:
  *(ushort *)(param_1 + 1) = uVar5 & 0xfffd;
  return;
}

