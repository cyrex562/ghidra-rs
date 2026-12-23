
void srclistRenumberCursors(long param_1,long param_2,int *param_3,int param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  long lVar4;
  
  if (0 < *param_3) {
    iVar2 = 0;
    piVar3 = param_3 + 2;
    do {
      if (iVar2 != param_4) {
        lVar4 = param_2 + (long)piVar3[0x10] * 4;
        if (((*(ushort *)((long)piVar3 + 0x3d) >> 5 & 1) == 0) ||
           (iVar1 = *(int *)(lVar4 + 4), iVar1 == 0)) {
          iVar1 = *(int *)(param_1 + 0x34);
          *(int *)(param_1 + 0x34) = iVar1 + 1;
          *(int *)(lVar4 + 4) = iVar1;
          iVar1 = *(int *)(param_2 + (long)piVar3[0x10] * 4 + 4);
        }
        lVar4 = *(long *)(piVar3 + 10);
        piVar3[0x10] = iVar1;
        for (; lVar4 != 0; lVar4 = *(long *)(lVar4 + 0x50)) {
          srclistRenumberCursors(param_1,param_2,*(undefined8 *)(lVar4 + 0x28),0xffffffff);
        }
      }
      iVar2 = iVar2 + 1;
      piVar3 = piVar3 + 0x1c;
    } while (iVar2 < *param_3);
  }
  return;
}

