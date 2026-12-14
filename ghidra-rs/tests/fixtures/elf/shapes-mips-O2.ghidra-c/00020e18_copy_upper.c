
void copy_upper(c_char *param_1,c_char *param_2)

{
  c_char cVar1;
  usize uVar2;
  c_char *pcVar3;
  uint uVar4;
  
  uVar2 = strlen(param_2);
  uVar4 = 1;
  if (1 < uVar2 + 1) {
    uVar4 = uVar2 + 1;
  }
  pcVar3 = param_1 + uVar4;
  do {
    cVar1 = *param_2;
    if ((byte)(cVar1 + 0x9fU) < 0x1a) {
      cVar1 = cVar1 + -0x20;
    }
    *param_1 = cVar1;
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  } while (param_1 != pcVar3);
  return;
}

