
undefined8 fixExprCb(long param_1,char *param_2)

{
  undefined8 *puVar1;
  
  puVar1 = *(undefined8 **)(param_1 + 0x28);
  if (*(char *)(puVar1 + 8) == '\0') {
    *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x40000000;
  }
  if (*param_2 != -0x65) {
    return 0;
  }
  if (*(char *)(*(long *)*puVar1 + 0xc5) == '\0') {
    sqlite3ErrorMsg((long *)*puVar1,"%s cannot use variables",puVar1[10]);
    return 2;
  }
  *param_2 = 'x';
  return 0;
}

