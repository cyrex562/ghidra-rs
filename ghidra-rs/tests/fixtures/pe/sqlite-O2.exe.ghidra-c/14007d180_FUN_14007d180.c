
void FUN_14007d180(undefined8 *param_1,char param_2,undefined8 param_3,undefined8 param_4)

{
  undefined4 uVar1;
  longlong *plVar2;
  undefined8 local_res20;
  
  if (*(char *)((longlong)param_1 + 0x10b) == '\x02') {
    local_res20 = param_4;
    plVar2 = (longlong *)FUN_140020970(*param_1,param_3,&local_res20);
    uVar1 = (undefined4)((longlong *)param_1[2])[0x13];
    FUN_140073cc0((longlong *)param_1[2],0xb4,uVar1,*(undefined4 *)(param_1 + 0x23),0,plVar2,
                  0xfffffff9);
    if (param_2 != '\0') {
      *(undefined4 *)(param_1 + 0x23) = uVar1;
    }
  }
  return;
}

