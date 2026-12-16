
void list_free(____align_8__u8 param_1)

{
  ____align_8__u8 puVar1;
  ____align_8__u8 local_8;
  
  local_8 = param_1;
  while (local_8 != (____align_8__u8)0x0) {
    puVar1 = *(____align_8__u8 *)(local_8 + 4);
    free(local_8);
    local_8 = puVar1;
  }
  return;
}

