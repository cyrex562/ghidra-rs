
void sqlite3VdbeEndCoroutine(long param_1,uint param_2)

{
  int iVar1;
  long lVar2;
  long lVar3;
  
  iVar1 = *(int *)(param_1 + 0x98);
  lVar3 = (long)iVar1;
  if (iVar1 < *(int *)(param_1 + 0x9c)) {
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    lVar2 = *(long *)(param_1 + 0x90);
    *(undefined4 *)(lVar2 + 0xc + lVar3 * 0x18) = 0;
    *(undefined8 *)(lVar2 + 0x10 + lVar3 * 0x18) = 0;
    *(undefined4 *)(lVar2 + lVar3 * 0x18) = 0x43;
    *(ulong *)(lVar2 + 4 + lVar3 * 0x18) = (ulong)param_2;
    lVar3 = *(long *)(param_1 + 0x18);
    *(undefined1 *)(lVar3 + 0x1f) = 0;
    *(undefined4 *)(lVar3 + 0x28) = 0;
    return;
  }
  growOp3(param_1,0x43,param_2,0,0);
  lVar3 = *(long *)(param_1 + 0x18);
  *(undefined1 *)(lVar3 + 0x1f) = 0;
  *(undefined4 *)(lVar3 + 0x28) = 0;
  return;
}

