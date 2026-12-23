
c_char * sqlite3ColumnColl(undefined8 *param_1)

{
  ushort uVar1;
  c_char *pcVar2;
  usize uVar3;
  
  uVar1 = *(ushort *)((long)param_1 + 0xe);
  if ((uVar1 >> 9 & 1) == 0) {
    pcVar2 = (c_char *)0x0;
  }
  else {
    pcVar2 = (c_char *)*param_1;
    uVar3 = strlen(pcVar2);
    pcVar2 = pcVar2 + uVar3;
    if ((uVar1 >> 2 & 1) != 0) {
      uVar3 = strlen(pcVar2 + 1);
      pcVar2 = pcVar2 + 1 + uVar3;
    }
    pcVar2 = pcVar2 + 1;
  }
  return pcVar2;
}

