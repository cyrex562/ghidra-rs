
c_char * ctermidLinux(____c_char maybe_path)

{
                    /* Unresolved local var: u8[8] * default_tty@[???] */
  if (maybe_path == (____c_char)0x0) {
    return (c_char *)__anon_838869305;
  }
                    /* Unresolved local var: c_char * path@[DW_OP_reg3(r3)] */
  maybe_path[8] = 0;
  maybe_path[4] = 0x2f;
  maybe_path[5] = 0x74;
  maybe_path[6] = 0x74;
  maybe_path[7] = 0x79;
  maybe_path[0] = 0x2f;
  maybe_path[1] = 100;
  maybe_path[2] = 0x65;
  maybe_path[3] = 0x76;
  return maybe_path;
}

