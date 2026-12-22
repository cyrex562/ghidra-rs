
undefined8 sqlite3_bind_parameter_index(long param_1,char *param_2)

{
  size_t sVar1;
  undefined8 uVar2;
  
  if ((param_2 == (char *)0x0) || (param_1 == 0)) {
    return 0;
  }
  sVar1 = strlen(param_2);
  uVar2 = sqlite3VListNameToNum(*(undefined8 *)(param_1 + 0xb8),param_2,(uint)sVar1 & 0x3fffffff);
  return uVar2;
}

