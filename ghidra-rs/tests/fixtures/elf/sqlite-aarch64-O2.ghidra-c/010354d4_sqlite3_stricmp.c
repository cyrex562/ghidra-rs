
int sqlite3_stricmp(byte *param_1,byte *param_2)

{
  byte bVar1;
  
  if (param_1 == (byte *)0x0) {
    return -(uint)(param_2 != (byte *)0x0);
  }
  if (param_2 == (byte *)0x0) {
    return 1;
  }
  do {
    bVar1 = *param_1;
    if (bVar1 == *param_2) {
      if (bVar1 == 0) {
        return 0;
      }
    }
    else if ((uint)(byte)sqlite3UpperToLower[bVar1] - (uint)(byte)sqlite3UpperToLower[*param_2] != 0
            ) {
      return (uint)(byte)sqlite3UpperToLower[bVar1] - (uint)(byte)sqlite3UpperToLower[*param_2];
    }
    param_1 = param_1 + 1;
    param_2 = param_2 + 1;
  } while( true );
}

