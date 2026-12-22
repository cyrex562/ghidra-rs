
ulong nocaseCollatingFunc(undefined8 param_1,int param_2,long param_3,int param_4,long param_5)

{
  int iVar1;
  ulong uVar2;
  
  if (param_3 == 0) {
    if (param_5 != 0) {
      return 0xffffffff;
    }
LAB_0040d10a:
    return (ulong)(uint)(param_2 - param_4);
  }
  if (param_5 == 0) {
    uVar2 = 1;
  }
  else {
    iVar1 = param_2;
    if (param_4 <= param_2) {
      iVar1 = param_4;
    }
    uVar2 = sqlite3_strnicmp_part_0(param_3,param_5,iVar1);
    if ((int)uVar2 == 0) goto LAB_0040d10a;
  }
  return uVar2;
}

