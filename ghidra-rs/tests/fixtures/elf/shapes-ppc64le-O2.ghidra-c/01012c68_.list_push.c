
void _list_push(undefined8 param_1,undefined4 param_2)

{
  ____align_8__u8 puVar1;
  
                    /* local function entry for global function list_push at {@address 01012c60} */
  puVar1 = _malloc(0x10);
  *(undefined4 *)puVar1 = param_2;
  *(undefined8 *)(puVar1 + 8) = param_1;
  return;
}

