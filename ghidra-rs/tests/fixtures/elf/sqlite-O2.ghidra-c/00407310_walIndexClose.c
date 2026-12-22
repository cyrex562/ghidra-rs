
void walIndexClose(long param_1,undefined4 param_2)

{
  long lVar1;
  long lVar2;
  
  if (*(char *)(param_1 + 0x3f) == '\x02') {
    if (*(int *)(param_1 + 0x28) < 1) {
      return;
    }
  }
  else if ((*(char *)(param_1 + 0x46) == '\0') || (*(int *)(param_1 + 0x28) < 1)) goto LAB_00407370;
  lVar1 = *(long *)(param_1 + 0x30);
  lVar2 = 0;
  do {
    sqlite3_free(*(undefined8 *)(lVar1 + lVar2 * 8));
    lVar1 = *(long *)(param_1 + 0x30);
    *(undefined8 *)(lVar1 + lVar2 * 8) = 0;
    lVar2 = lVar2 + 1;
  } while ((int)lVar2 < *(int *)(param_1 + 0x28));
  if (*(char *)(param_1 + 0x3f) == '\x02') {
    return;
  }
LAB_00407370:
                    /* WARNING: Could not recover jumptable at 0x00407385. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(**(long **)(param_1 + 8) + 0x80))(*(long **)(param_1 + 8),param_2);
  return;
}

