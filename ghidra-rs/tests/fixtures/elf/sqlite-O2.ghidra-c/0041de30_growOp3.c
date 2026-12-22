
int growOp3(long param_1,undefined1 param_2,undefined4 param_3,undefined4 param_4,undefined4 param_5
           )

{
  undefined1 *puVar1;
  int iVar2;
  
  do {
    iVar2 = growOpArray_isra_0(param_1);
    if (iVar2 != 0) {
      return 1;
    }
    iVar2 = *(int *)(param_1 + 0x98);
  } while (*(int *)(param_1 + 0x9c) <= iVar2);
  *(int *)(param_1 + 0x98) = iVar2 + 1;
  puVar1 = (undefined1 *)(*(long *)(param_1 + 0x90) + (long)iVar2 * 0x18);
  *puVar1 = param_2;
  *(undefined2 *)(puVar1 + 2) = 0;
  *(undefined4 *)(puVar1 + 4) = param_3;
  *(undefined4 *)(puVar1 + 8) = param_4;
  *(undefined4 *)(puVar1 + 0xc) = param_5;
  *(undefined8 *)(puVar1 + 0x10) = 0;
  puVar1[1] = 0;
  return iVar2;
}

