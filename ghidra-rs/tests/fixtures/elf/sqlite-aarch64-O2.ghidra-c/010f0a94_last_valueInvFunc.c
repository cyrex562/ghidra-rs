
void last_valueInvFunc(long param_1)

{
  int iVar1;
  undefined8 *puVar2;
  
  if ((*(ushort *)(*(long *)(param_1 + 0x10) + 8) >> 0xd & 1) == 0) {
    puVar2 = (undefined8 *)createAggContext(param_1,0x10);
  }
  else {
    puVar2 = *(undefined8 **)(*(long *)(param_1 + 0x10) + 0x10);
  }
  if ((puVar2 != (undefined8 *)0x0) &&
     (iVar1 = *(int *)(puVar2 + 1), *(int *)(puVar2 + 1) = iVar1 + -1, iVar1 + -1 == 0)) {
    sqlite3ValueFree(*puVar2);
    *puVar2 = 0;
  }
  return;
}

