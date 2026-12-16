
int printf(char *fmt,...)

{
  int iVar1;
  undefined4 in__r4;
  undefined4 in__r5;
  undefined4 in__r6;
  undefined4 in__r7;
  undefined4 in__r8;
  undefined4 in__r9;
  undefined4 in__r10;
  undefined4 uStack00000008;
  char *local_70;
  undefined4 local_6c;
  undefined4 local_68;
  undefined4 local_64;
  undefined4 local_60;
  undefined4 local_5c;
  undefined4 local_58;
  undefined4 local_54;
  __va_list_tag local_10;
  
                    /* Unresolved local var: va_list ap@[???]
                       Unresolved local var: int ret@[???] */
  local_10.reg_save_area = &local_70;
  local_10.overflow_arg_area = &uStack00000008;
  local_10.gpr = '\x01';
  local_10.fpr = '\0';
  local_70 = fmt;
  local_6c = in__r4;
  local_68 = in__r5;
  local_64 = in__r6;
  local_60 = in__r7;
  local_5c = in__r8;
  local_58 = in__r9;
  local_54 = in__r10;
  iVar1 = vfprintf((FILE_conflict *)&__stdout_FILE,fmt,&local_10);
  return iVar1;
}

