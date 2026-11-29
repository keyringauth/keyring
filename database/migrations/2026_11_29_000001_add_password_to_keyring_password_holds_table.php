<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * The password a hold was placed over, so a change away from it and
 * straight back doesn't count as a new one, and when the hold was lifted,
 * so that's still known for a while after the password changes. Holds
 * placed before now have no password: they work as before. Rolling it
 * back deletes the lifted ones, which would otherwise be held again.
 */
return new class extends Migration
{
    public function up(): void
    {
        Schema::table('keyring_password_holds', function (Blueprint $table) {
            $table->string('password')->nullable();
            $table->timestamp('lifted_at')->nullable()->index('keyring_password_holds_lifted_at_index');
        });
    }

    public function down(): void
    {
        // Without lifted_at, a lifted hold reads as one in force.
        DB::table('keyring_password_holds')->whereNotNull('lifted_at')->delete();

        Schema::table('keyring_password_holds', function (Blueprint $table) {
            $table->dropIndex('keyring_password_holds_lifted_at_index');
            $table->dropColumn(['password', 'lifted_at']);
        });
    }
};
