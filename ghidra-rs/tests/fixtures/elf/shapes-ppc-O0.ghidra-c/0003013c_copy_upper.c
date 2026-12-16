
void copy_upper(int param_1,c_char *param_2)

{
  usize uVar1;
  c_char cVar2;
  uint local_14;
  
  uVar1 = strlen(param_2);
  for (local_14 = 0; local_14 <= uVar1; local_14 = local_14 + 1) {
    if ((param_2[local_14] < 0x61) || (0x7a < param_2[local_14])) {
      cVar2 = param_2[local_14];
    }
    else {
      cVar2 = param_2[local_14] - 0x20;
    }
    *(c_char *)(param_1 + local_14) = cVar2;
  }
  return;
}

