
void list_free(____align_8__u8 param_1)

{
  ____align_8__u8 puVar1;
  
  while (param_1 != (____align_8__u8)0x0) {
    puVar1 = *(____align_8__u8 *)(param_1 + 4);
    free(param_1);
    param_1 = puVar1;
  }
  return;
}

