
void explainSimpleCount(long param_1,undefined8 *param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  char *pcVar2;
  char *pcVar3;
  
  if (*(char *)(param_1 + 0x10b) != '\x02') {
    return;
  }
  if (param_3 == (undefined8 *)0x0) {
    uVar1 = *param_2;
LAB_010c08ac:
    pcVar2 = "";
    pcVar3 = "";
  }
  else {
    if (*(char *)(param_2 + 6) < '\0') {
      uVar1 = *param_2;
      if ((*(ushort *)((long)param_3 + 99) & 3) == 2) goto LAB_010c08ac;
    }
    else {
      uVar1 = *param_2;
    }
    pcVar3 = (char *)*param_3;
    pcVar2 = " USING COVERING INDEX ";
  }
  sqlite3VdbeExplain(param_1,0,"SCAN %s%s%s",uVar1,pcVar2,pcVar3);
  return;
}

