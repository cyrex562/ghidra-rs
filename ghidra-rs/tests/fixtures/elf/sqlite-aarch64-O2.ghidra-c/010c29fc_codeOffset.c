
void codeOffset(long param_1,int param_2,undefined4 param_3)

{
  int iVar1;
  undefined4 *puVar2;
  
  if (0 < param_2) {
    iVar1 = *(int *)(param_1 + 0x98);
    if (*(int *)(param_1 + 0x9c) <= iVar1) {
      growOp3(param_1,0x31,param_2,param_3,1);
      return;
    }
    puVar2 = (undefined4 *)(*(long *)(param_1 + 0x90) + (long)iVar1 * 0x18);
    *(int *)(param_1 + 0x98) = iVar1 + 1;
    *puVar2 = 0x31;
    puVar2[1] = param_2;
    puVar2[2] = param_3;
    puVar2[3] = 1;
    *(undefined8 *)(puVar2 + 4) = 0;
  }
  return;
}

