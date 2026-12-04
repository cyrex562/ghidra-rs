
void FUN_140005210(void)

{
  longlong *plVar1;
  int iVar2;
  undefined8 *puVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  
  puVar4 = (undefined8 *)FUN_140036100();
  puVar3 = (undefined8 *)*puVar4;
  if (puVar3 == (undefined8 *)0x0) {
    return;
  }
  if ((ulonglong)puVar3[0xc] >> 8 == 0x434c4e47432b2b) {
    iVar2 = *(int *)(puVar3 + 7);
    if (-1 < iVar2) {
      *(int *)(puVar3 + 7) = iVar2 + -1;
      if (iVar2 + -1 != 0) {
        return;
      }
      *puVar4 = puVar3[6];
      puVar4 = puVar3;
      if (*(char *)(puVar3 + 0xc) == '\x01') {
        puVar4 = (undefined8 *)(puVar3[1] + -0xa0);
        FUN_140036590(puVar3);
      }
      LOCK();
      plVar1 = puVar4 + 1;
      *plVar1 = *plVar1 + -1;
      UNLOCK();
      if (*plVar1 != 0) {
        return;
      }
      if ((code *)puVar4[3] != (code *)0x0) {
        (*(code *)puVar4[3])(puVar4 + 0x14);
      }
      FUN_140036590(puVar4);
      return;
    }
    *(int *)(puVar3 + 7) = iVar2 + 1;
    if (iVar2 + 1 != 0) {
      return;
    }
    uVar5 = puVar3[6];
  }
  else {
    FUN_140036700((longlong)(puVar3 + 0xc));
    uVar5 = 0;
  }
  *puVar4 = uVar5;
  return;
}

