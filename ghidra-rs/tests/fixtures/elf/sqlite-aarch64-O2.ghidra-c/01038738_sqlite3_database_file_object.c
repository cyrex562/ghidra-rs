
undefined8 sqlite3_database_file_object(long param_1)

{
  char *pcVar1;
  
  for (pcVar1 = (char *)(param_1 + -4);
      (((pcVar1[3] != '\0' || (pcVar1[2] != '\0')) || (pcVar1[1] != '\0')) || (*pcVar1 != '\0'));
      pcVar1 = pcVar1 + -1) {
  }
  return *(undefined8 *)(*(long *)(pcVar1 + -8) + 0x48);
}

