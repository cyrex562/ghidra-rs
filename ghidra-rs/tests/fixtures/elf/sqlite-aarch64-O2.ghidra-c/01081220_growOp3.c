
int growOp3(long param_1,undefined1 param_2,undefined4 param_3,undefined4 param_4,undefined4 param_5
           )

{
  int iVar1;
  undefined1 *puVar2;
  
  do {
    iVar1 = growOpArray(param_1);
    if (iVar1 != 0) {
      return 1;
    }
    iVar1 = *(int *)(param_1 + 0x98);
  } while (*(int *)(param_1 + 0x9c) <= iVar1);
  puVar2 = (undefined1 *)(*(long *)(param_1 + 0x90) + (long)iVar1 * 0x18);
  *(int *)(param_1 + 0x98) = iVar1 + 1;
  *puVar2 = param_2;
  *(undefined2 *)(puVar2 + 2) = 0;
  *(undefined4 *)(puVar2 + 4) = param_3;
  *(undefined4 *)(puVar2 + 8) = param_4;
  *(undefined4 *)(puVar2 + 0xc) = param_5;
  *(undefined8 *)(puVar2 + 0x10) = 0;
  puVar2[1] = 0;
  return iVar1;
}

