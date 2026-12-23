
void sqlite3ExprCode(long param_1,long param_2,int param_3)

{
  int iVar1;
  int iVar2;
  long lVar3;
  undefined1 uVar4;
  undefined1 *puVar5;
  
  if (*(long *)(param_1 + 0x10) != 0) {
    iVar2 = sqlite3ExprCodeTarget();
    if (iVar2 != param_3) {
      if ((param_2 == 0) || ((*(byte *)(param_2 + 6) >> 5 & 1) == 0)) {
        uVar4 = 0x4f;
      }
      else {
        uVar4 = 0x4e;
      }
      lVar3 = *(long *)(param_1 + 0x10);
      iVar1 = *(int *)(lVar3 + 0x98);
      if (*(int *)(lVar3 + 0x9c) <= iVar1) {
        growOp3();
        return;
      }
      puVar5 = (undefined1 *)(*(long *)(lVar3 + 0x90) + (long)iVar1 * 0x18);
      *(int *)(lVar3 + 0x98) = iVar1 + 1;
      *puVar5 = uVar4;
      *(undefined2 *)(puVar5 + 2) = 0;
      *(int *)(puVar5 + 4) = iVar2;
      *(int *)(puVar5 + 8) = param_3;
      *(undefined4 *)(puVar5 + 0xc) = 0;
      *(undefined8 *)(puVar5 + 0x10) = 0;
      puVar5[1] = 0;
    }
  }
  return;
}

