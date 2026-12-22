
undefined8 pragmaVtabColumn(long *param_1,undefined8 *param_2,uint param_3)

{
  long *plVar1;
  long lVar2;
  undefined4 uVar3;
  undefined1 *puVar4;
  
  if ((int)(uint)*(byte *)(*param_1 + 0x29) <= (int)param_3) {
    setResultStrOrError(param_2,param_1[(long)(int)(param_3 - *(byte *)(*param_1 + 0x29)) + 3],
                        0xffffffff,1,0xffffffffffffffff);
    return 0;
  }
  plVar1 = (long *)param_1[1];
  if (plVar1 == (long *)0x0) {
    puVar4 = nullMem_16;
  }
  else {
    if ((plVar1[0x15] == 0) || (*(ushort *)(plVar1 + 0x19) <= param_3)) {
      lVar2 = *plVar1;
      *(undefined4 *)(lVar2 + 0x50) = 0x19;
      sqlite3ErrorFinish(lVar2,0x19);
      puVar4 = nullMem_16;
    }
    else {
      puVar4 = (undefined1 *)((long)(int)param_3 * 0x38 + plVar1[0x15]);
      if ((*(ushort *)(puVar4 + 8) & 0x800) != 0) {
        *(ushort *)(puVar4 + 8) = *(ushort *)(puVar4 + 8) & 0xf7ff | 0x1000;
      }
    }
    if ((*(char *)(*plVar1 + 99) != '\0') || (uVar3 = 0, (int)plVar1[7] != 0)) {
      uVar3 = apiHandleError();
    }
    *(undefined4 *)(plVar1 + 7) = uVar3;
  }
  sqlite3VdbeMemCopy(*param_2,puVar4);
  return 0;
}

