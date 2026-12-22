
void srclistRenumberCursors(long param_1,long param_2,int *param_3,int param_4)

{
  int *piVar1;
  long lVar2;
  int iVar3;
  int iVar4;
  int *piVar5;
  
  if (0 < *param_3) {
    iVar4 = 0;
    piVar5 = param_3 + 2;
    do {
      if (param_4 != iVar4) {
        piVar1 = (int *)(param_2 + 4 + (long)piVar5[0x10] * 4);
        if (((*(byte *)((long)piVar5 + 0x3d) & 0x20) == 0) || (iVar3 = *piVar1, iVar3 == 0)) {
          iVar3 = *(int *)(param_1 + 0x34);
          *(int *)(param_1 + 0x34) = iVar3 + 1;
          *piVar1 = iVar3;
          iVar3 = *(int *)(param_2 + 4 + (long)piVar5[0x10] * 4);
        }
        lVar2 = *(long *)(piVar5 + 10);
        piVar5[0x10] = iVar3;
        for (; lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x50)) {
          srclistRenumberCursors(param_1,param_2,*(undefined8 *)(lVar2 + 0x28),0xffffffff);
        }
      }
      iVar4 = iVar4 + 1;
      piVar5 = piVar5 + 0x1c;
    } while (iVar4 < *param_3);
  }
  return;
}

