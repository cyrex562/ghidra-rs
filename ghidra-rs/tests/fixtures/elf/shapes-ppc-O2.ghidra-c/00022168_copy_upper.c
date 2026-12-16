
void copy_upper(int param_1,c_char *param_2)

{
  undefined4 extraout_var;
  usize uVar1;
  c_char *pcVar2;
  ulonglong uVar3;
  c_char cVar4;
  
  uVar1 = strlen(param_2);
  uVar3 = CONCAT44(extraout_var,uVar1) + 1;
  if ((uVar3 & 0xffffffff) < 2) {
    uVar3 = 1;
  }
  param_2 = param_2 + -1;
  pcVar2 = (c_char *)(param_1 + -1);
  do {
    param_2 = param_2 + 1;
    cVar4 = *param_2;
    if ((byte)(cVar4 + 0x9f) < 0x1a) {
      cVar4 = cVar4 - 0x20;
    }
    pcVar2 = pcVar2 + 1;
    *pcVar2 = cVar4;
    uVar3 = uVar3 - 1;
  } while (uVar3 != 0);
  return;
}

