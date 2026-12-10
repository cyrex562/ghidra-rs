
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

int format_into(char *param_1,size_t param_2,char *param_3,undefined8 param_4,undefined8 param_5,
               undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  long lVar1;
  int iVar2;
  undefined1 auStack_a0 [8];
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  undefined1 *local_70;
  undefined1 **ppuStack_68;
  undefined1 *local_60;
  undefined8 uStack_58;
  
  lVar1 = ___stack_chk_guard;
  ppuStack_68 = &local_70;
  local_60 = auStack_a0;
  uStack_58 = 0xffffff80ffffffd8;
  local_98 = param_4;
  local_90 = param_5;
  local_88 = param_6;
  local_80 = param_7;
  local_78 = param_8;
  local_70 = (undefined1 *)register0x00000008;
  iVar2 = vsnprintf(param_1,param_2,param_3,&local_70);
  if (___stack_chk_guard - lVar1 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - lVar1);
  }
  return iVar2;
}

