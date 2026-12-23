
ulong64 strlen(schar *param_1)

{
  ulong64 uVar1;
  ulong64 uVar2;
  
  uVar1 = 0;
  do {
    uVar2 = uVar1;
    uVar1 = uVar2 + 1;
  } while (param_1[uVar2] != '\0');
  return uVar2;
}

