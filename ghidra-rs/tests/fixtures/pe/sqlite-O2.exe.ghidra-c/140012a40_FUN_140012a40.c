
undefined8 FUN_140012a40(longlong param_1,longlong param_2,undefined8 param_3)

{
  longlong lVar1;
  
  *(longlong *)(param_1 + 0x1f8) = param_2;
  *(undefined8 *)(param_1 + 0x200) = param_3;
  if (param_2 != 0) {
    for (lVar1 = *(longlong *)(param_1 + 8); lVar1 != 0; lVar1 = *(longlong *)(lVar1 + 0x10)) {
      *(uint *)(lVar1 + 0xd0) = *(uint *)(lVar1 + 0xd0) & 0xfffffffc | 2;
    }
  }
  return 0;
}

