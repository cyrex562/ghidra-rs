
int FUN_140001300(int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  undefined8 *puVar4;
  char *_Str;
  size_t sVar5;
  longlong *local_48;
  longlong *local_40;
  
  puVar4 = (undefined8 *)FUN_140005160(0x28);
  if (puVar4 == (undefined8 *)0x0) {
    local_48 = (longlong *)0x0;
  }
  else {
    local_48 = FUN_1400036a0(puVar4,"gadget",param_1);
  }
  if (local_48 == (longlong *)0x0) {
    local_40 = (longlong *)0x0;
  }
  else {
    local_40 = local_48 + 2;
  }
  iVar1 = (**(code **)(*local_40 + 8))(local_40,2);
  iVar2 = (**(code **)(*local_40 + 8))(local_40,3);
  _Str = (char *)(**(code **)(*local_48 + 8))(local_48);
  sVar5 = strlen(_Str);
  iVar3 = FUN_140004fc0((longlong)local_48);
  if (local_40 != (longlong *)0x0) {
    (**(code **)*local_40)(local_40,1);
  }
  return iVar1 + iVar2 + (int)sVar5 + iVar3;
}

