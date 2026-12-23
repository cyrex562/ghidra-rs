
undefined8 createAggContext(long param_1,uint param_2)

{
  ____u8 dest;
  undefined8 uVar1;
  undefined8 *puVar2;
  
  puVar2 = *(undefined8 **)(param_1 + 0x10);
  if ((int)param_2 < 1) {
    if ((*(ushort *)(puVar2 + 1) & 0x2400) == 0) {
      *(undefined2 *)(puVar2 + 1) = 1;
    }
    else {
      vdbeMemClearExternAndSetNull(puVar2);
    }
    uVar1 = 0;
    puVar2[2] = 0;
  }
  else {
    if (*(int *)(puVar2 + 4) < (int)param_2) {
      sqlite3VdbeMemGrow(puVar2,(ulong)param_2,0);
      dest = (____u8)puVar2[2];
    }
    else {
      dest = (____u8)puVar2[3];
      puVar2[2] = dest;
    }
    uVar1 = *(undefined8 *)(param_1 + 8);
    *(undefined2 *)(puVar2 + 1) = 0x2000;
    *puVar2 = uVar1;
    if (dest == (____u8)0x0) {
      uVar1 = 0;
    }
    else {
      fastMemset(dest,0,(ulong)param_2);
      uVar1 = puVar2[2];
    }
  }
  return uVar1;
}

