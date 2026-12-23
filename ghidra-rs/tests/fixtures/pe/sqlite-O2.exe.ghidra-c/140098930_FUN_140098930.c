
void FUN_140098930(undefined8 *param_1,undefined8 *param_2,longlong param_3)

{
  undefined8 uVar1;
  
  if (*(char *)((longlong)param_1 + 0x10b) == '\x02') {
    if (param_3 == 0) {
      uVar1 = *param_2;
    }
    else if ((*(byte *)(param_2 + 6) & 0x80) == 0) {
      uVar1 = *param_2;
    }
    else {
      uVar1 = *param_2;
    }
    FUN_14007d180(param_1,'\0',"SCAN %s%s%s",uVar1);
  }
  return;
}

