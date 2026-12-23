
void codeTableLocks(long param_1)

{
  undefined4 *puVar1;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  
  if (0 < *(int *)(param_1 + 0x88)) {
    uVar2 = *(undefined8 *)(param_1 + 0x10);
    lVar3 = 0;
    lVar4 = 0;
    do {
      puVar1 = (undefined4 *)(*(long *)(param_1 + 0x90) + lVar3);
      sqlite3VdbeAddOp4(uVar2,0xa7,*puVar1,puVar1[1],*(undefined1 *)(puVar1 + 2),
                        *(undefined8 *)(puVar1 + 4),0xffffffff);
      lVar4 = lVar4 + 1;
      lVar3 = lVar3 + 0x18;
    } while (lVar4 < *(int *)(param_1 + 0x88));
  }
  return;
}

