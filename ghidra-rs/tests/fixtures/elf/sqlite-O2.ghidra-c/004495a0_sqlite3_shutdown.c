
undefined8 sqlite3_shutdown(void)

{
  int iVar1;
  
  if ((DAT_004d92b4 != 0) && (iVar1 = sqlite3_initialize(), iVar1 == 0)) {
    sqlite3_free(DAT_004db548);
    DAT_004db548 = 0;
    sqlite3Autoext = 0;
  }
  DAT_004d92b4 = 0;
  if ((DAT_004d92c4 != 0) && (DAT_004d92b4 = 0, DAT_004d9220 != (code *)0x0)) {
    (*DAT_004d9220)(DAT_004d9210);
  }
  DAT_004d92c4 = 0;
  if (DAT_004d92c0 != 0) {
    if (DAT_004d91b0 != (code *)0x0) {
      (*DAT_004d91b0)(DAT_004d91b8);
    }
    DAT_004d92c0 = 0;
    sqlite3_data_directory = 0;
    sqlite3_temp_directory = 0;
    mem0._0_16_ = (undefined1  [16])0x0;
    mem0._16_16_ = (undefined1  [16])0x0;
  }
  if (DAT_004d92bc != 0) {
    DAT_004d92bc = 0;
  }
  return 0;
}

