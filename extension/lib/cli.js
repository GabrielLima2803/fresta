import Gio from 'gi://Gio';
import GLib from 'gi://GLib';

Gio._promisify(Gio.Subprocess.prototype, 'communicate_utf8_async');

/** Executa o comando fresta, sem shell: argumentos nunca viram comandos. */
export class FrestaCli {
  constructor() {
    this._cancellable = new Gio.Cancellable();
  }

  get isCancelled() {
    return this._cancellable.is_cancelled();
  }

  /** @returns {Promise<string>} o relatório em JSON */
  scan() {
    return this._run(['scan', '--format', 'json', '--record']);
  }

  /** @returns {Promise<string>} as mudanças mais recentes em JSON */
  history(limit) {
    return this._run(['history', '--format', 'json', '--limit', String(limit)]);
  }

  trust(id) {
    return this._run(['trust', id]);
  }

  untrust(id) {
    return this._run(['untrust', id]);
  }

  cancel() {
    this._cancellable.cancel();
  }

  async _run(args) {
    const process = Gio.Subprocess.new(
      [findBinary(), ...args],
      Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_PIPE,
    );
    const [stdout, stderr] = await process.communicate_utf8_async(null, this._cancellable);
    if (!process.get_successful()) {
      throw new Error(stderr.trim() || 'o comando fresta falhou sem dizer o motivo');
    }
    return stdout;
  }
}

function findBinary() {
  // A sessão gráfica nem sempre tem ~/.local/bin no PATH.
  const userBinary = GLib.build_filenamev([GLib.get_home_dir(), '.local', 'bin', 'fresta']);
  if (GLib.file_test(userBinary, GLib.FileTest.IS_EXECUTABLE)) return userBinary;

  const systemBinary = GLib.find_program_in_path('fresta');
  if (!systemBinary) throw new Error('comando fresta não encontrado: rode "make install"');
  return systemBinary;
}
