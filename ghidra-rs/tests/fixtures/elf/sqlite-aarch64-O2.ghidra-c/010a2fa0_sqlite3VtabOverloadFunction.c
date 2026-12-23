
____u8 sqlite3VtabOverloadFunction(long param_1,____u8 param_2,undefined4 param_3,char *param_4)

{
  int iVar1;
  usize uVar2;
  ____u8 dest;
  long lVar3;
  long *plVar4;
  long *plVar5;
  undefined8 uVar6;
  code *pcVar7;
  c_char *s;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 local_38;
  undefined8 local_18;
  
  local_18 = 0;
  local_38 = 0;
  if ((((param_4 == (char *)0x0) || (*param_4 != -0x5a)) ||
      (lVar3 = *(long *)(param_4 + 0x40), lVar3 == 0)) || (*(char *)(lVar3 + 0x3f) != '\x01')) {
    return param_2;
  }
  plVar4 = (long *)(lVar3 + 0x50);
  do {
    plVar5 = (long *)*plVar4;
    plVar4 = plVar5 + 5;
  } while (*plVar5 != param_1);
  pcVar7 = *(code **)(*(long *)plVar5[2] + 0x90);
  if (pcVar7 == (code *)0x0) {
    return param_2;
  }
  iVar1 = (*pcVar7)((long *)plVar5[2],param_3,*(undefined8 *)(param_2 + 0x38),&local_18,&local_38);
  if (iVar1 == 0) {
    return param_2;
  }
  if (*(c_char **)(param_2 + 0x38) == (c_char *)0x0) {
    uVar2 = 0x49;
  }
  else {
    uVar2 = strlen(*(c_char **)(param_2 + 0x38));
    uVar2 = (uVar2 & 0x3fffffff) + 0x49;
  }
  if (param_1 == 0) {
    dest = (____u8)sqlite3Malloc(uVar2);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN(param_1,uVar2);
  }
  if (dest == (____u8)0x0) {
    return param_2;
  }
  fastMemset(dest,0,uVar2);
  uVar11 = *(undefined8 *)(param_2 + 0x28);
  uVar10 = *(undefined8 *)(param_2 + 0x20);
  uVar8 = *(undefined8 *)(param_2 + 0x30);
  uVar6 = *(undefined8 *)(param_2 + 0x40);
  uVar13 = *(undefined8 *)(param_2 + 0x18);
  uVar12 = *(undefined8 *)(param_2 + 0x10);
  *(undefined8 *)(dest + 0x38) = *(undefined8 *)(param_2 + 0x38);
  *(undefined8 *)(dest + 0x30) = uVar8;
  uVar9 = *(undefined8 *)(param_2 + 8);
  uVar8 = *(undefined8 *)param_2;
  *(undefined8 *)(dest + 0x18) = uVar13;
  *(undefined8 *)(dest + 0x10) = uVar12;
  *(undefined8 *)(dest + 0x28) = uVar11;
  *(undefined8 *)(dest + 0x20) = uVar10;
  *(____u8 *)(dest + 0x38) = dest + 0x48;
  *(undefined8 *)(dest + 0x40) = uVar6;
  *(undefined8 *)(dest + 8) = uVar9;
  *(undefined8 *)dest = uVar8;
  s = *(c_char **)(param_2 + 0x38);
  if (s == (c_char *)0x0) {
    uVar2 = 1;
  }
  else {
    uVar2 = strlen(s);
    uVar2 = (uVar2 & 0x3fffffff) + 1;
  }
  memcpyFast(dest + 0x48,s,uVar2);
  *(undefined8 *)(dest + 0x18) = local_18;
  *(undefined8 *)(dest + 8) = local_38;
  *(uint *)(dest + 4) = *(uint *)(dest + 4) | 0x10;
  return dest;
}

