
int sqlite3_strnicmp_part_0(byte *param_1,byte *param_2,int param_3)

{
  if (0 < param_3) {
    do {
      param_3 = param_3 + -1;
      if ((*param_1 == 0) || (sqlite3UpperToLower[*param_1] != sqlite3UpperToLower[*param_2])) {
        return (uint)(byte)sqlite3UpperToLower[*param_1] - (uint)(byte)sqlite3UpperToLower[*param_2]
        ;
      }
      param_1 = param_1 + 1;
      param_2 = param_2 + 1;
    } while (param_3 != 0);
  }
  return 0;
}

