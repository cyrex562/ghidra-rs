
void sqlite3VdbeChangeToNoop_isra_0(long *param_1,int param_2)

{
  undefined2 *puVar1;
  
  if (*(char *)(*param_1 + 99) == '\0') {
    puVar1 = (undefined2 *)(param_1[0x12] + (long)param_2 * 0x18);
    freeP4(*param_1,(int)*(char *)((long)puVar1 + 1),*(undefined8 *)(puVar1 + 8));
    *(undefined8 *)(puVar1 + 8) = 0;
    *puVar1 = 0xb3;
    return;
  }
  return;
}

