
void sqlite3SelectWrongNumTermsError(undefined8 param_1,char *param_2)

{
  char *pcVar1;
  
  if (((byte)param_2[5] >> 1 & 1) != 0) {
    sqlite3ErrorMsg(param_1,"all VALUES must have the same number of terms");
    return;
  }
  if ((byte)(*param_2 + 0x7aU) < 3) {
    pcVar1 = (&PTR_s_UNION_ALL_01108000)[(byte)(*param_2 + 0x7a)];
  }
  else {
    pcVar1 = "UNION";
  }
  sqlite3ErrorMsg(param_1,
                  "SELECTs to the left and right of %s do not have the same number of result columns"
                  ,pcVar1);
  return;
}

