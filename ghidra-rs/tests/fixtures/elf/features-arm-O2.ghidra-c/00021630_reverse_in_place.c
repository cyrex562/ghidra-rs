
void reverse_in_place(c_char *param_1)

{
  c_char cVar1;
  usize uVar2;
  c_char *pcVar3;
  uint uVar4;
  
  uVar2 = strlen(param_1);
  uVar4 = uVar2 >> 1;
  if (uVar4 != 0) {
    pcVar3 = param_1 + uVar2;
    do {
      pcVar3 = pcVar3 + -1;
      cVar1 = *param_1;
      uVar4 = uVar4 - 1;
      *param_1 = *pcVar3;
      *pcVar3 = cVar1;
      param_1 = param_1 + 1;
    } while (uVar4 != 0);
  }
  return;
}

