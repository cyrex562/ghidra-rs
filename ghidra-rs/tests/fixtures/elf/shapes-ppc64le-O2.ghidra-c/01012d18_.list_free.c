
void _list_free(____align_8__u8 param_1)

{
  ____align_8__u8 puVar1;
  
                    /* local function entry for global function list_free at {@address 01012d10} */
  if (param_1 == (____align_8__u8)0x0) {
    return;
  }
  do {
    puVar1 = *(____align_8__u8 *)(param_1 + 8);
    _free(param_1);
    param_1 = puVar1;
  } while (puVar1 != (____align_8__u8)0x0);
  return;
}

