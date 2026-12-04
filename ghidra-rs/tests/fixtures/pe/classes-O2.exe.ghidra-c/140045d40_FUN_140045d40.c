
void FUN_140045d40(longlong param_1,longlong *param_2)

{
  longlong lVar1;
  
  lVar1 = *(longlong *)(param_1 + 0x10);
  (**(code **)(*param_2 + 0x10))(param_2,lVar1);
  if ((*(byte *)(lVar1 + 9) & 0xc0) != 0x40) {
    (**(code **)(*param_2 + 0x18))(param_2,lVar1);
  }
                    /* WARNING: Could not recover jumptable at 0x000140045d8f. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*param_2 + 0x18))(param_2,*(undefined8 *)(param_1 + 0x18));
  return;
}

