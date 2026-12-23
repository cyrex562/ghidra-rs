
void checkPtrmap(undefined8 *param_1,ulong param_2,char param_3,int param_4)

{
  int iVar1;
  int local_38;
  char local_34 [4];
  
  iVar1 = ptrmapGet(*param_1,param_2,local_34,&local_38);
  if (iVar1 == 0) {
    if ((local_34[0] != param_3) || (local_38 != param_4)) {
      checkAppendMsg(param_1,"Bad ptr map entry key=%d expected=(%d,%d) got=(%d,%d)",
                     param_2 & 0xffffffff,param_3,param_4);
    }
  }
  else {
    if ((iVar1 == 0xc0a) || (iVar1 == 7)) {
      *(undefined4 *)((long)param_1 + 0x24) = 1;
    }
    checkAppendMsg(param_1,"Failed to read ptrmap key=%d",param_2 & 0xffffffff);
  }
  return;
}

