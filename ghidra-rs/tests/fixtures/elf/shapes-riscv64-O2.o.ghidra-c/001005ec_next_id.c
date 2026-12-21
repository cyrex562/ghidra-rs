
void next_id(void)

{
                    /* WARNING: Read-only address (ram,0x0010067e) is written */
  iRam000000000010067e = next_id_id + 1;
  return;
}

