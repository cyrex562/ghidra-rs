
void copy_upper(int param_1,c_char *param_2)

{
  c_char cVar1;
  usize uVar2;
  uint local_18;
  
  uVar2 = strlen(param_2);
  for (local_18 = 0; local_18 <= uVar2; local_18 = local_18 + 1) {
    if ((param_2[local_18] < 0x61) || (0x7a < param_2[local_18])) {
      cVar1 = param_2[local_18];
    }
    else {
      cVar1 = param_2[local_18] + -0x20;
    }
    *(c_char *)(param_1 + local_18) = cVar1;
  }
  return;
}

