
void autoIncStep(long param_1,int param_2,undefined4 param_3)

{
  int iVar1;
  long lVar2;
  undefined4 *puVar3;
  
  if (0 < param_2) {
    lVar2 = *(long *)(param_1 + 0x10);
    iVar1 = *(int *)(lVar2 + 0x98);
    if (*(int *)(lVar2 + 0x9c) <= iVar1) {
      growOp3(lVar2,0x9d,param_2,param_3,0);
      return;
    }
    puVar3 = (undefined4 *)(*(long *)(lVar2 + 0x90) + (long)iVar1 * 0x18);
    *(int *)(lVar2 + 0x98) = iVar1 + 1;
    *puVar3 = 0x9d;
    puVar3[1] = param_2;
    puVar3[2] = param_3;
    puVar3[3] = 0;
    *(undefined8 *)(puVar3 + 4) = 0;
  }
  return;
}

