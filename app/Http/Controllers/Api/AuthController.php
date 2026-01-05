<?php

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use Illuminate\Http\Request;
use App\Models\User;
use App\Models\OtpCode;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Mail;
use App\Mail\SendOtpMail;
use Carbon\Carbon;
use Illuminate\Support\Facades\Validator;

class AuthController extends Controller
{
    // 1. REGISTER
    public function register(Request $request)
    {
        // Validasi input
        $validator = Validator::make($request->all(), [
            'name' => 'required|string|max:255',
            'email' => 'required|string|email|max:255|unique:users',
            'password' => 'required|string|min:6',
        ]);

        if ($validator->fails()) {
            return response()->json($validator->errors(), 400);
        }

        // Buat User Baru (Status belum verified secara logika aplikasi Android nanti)
        $user = User::create([
            'name' => $request->name,
            'email' => $request->email,
            'password' => Hash::make($request->password),
        ]);

        // Generate OTP
        $otp = rand(100000, 999999);

        // Simpan OTP ke database
        OtpCode::updateOrCreate(
            ['email' => $request->email],
            ['otp' => $otp, 'expires_at' => Carbon::now()->addMinutes(5)]
        );

        // Kirim Email
        try {
            Mail::to($request->email)->send(new SendOtpMail($otp));
        } catch (\Exception $e) {
            return response()->json([
                'message' => 'User created but failed to send OTP',
                'error' => $e->getMessage()
            ], 500);
        }

        return response()->json([
            'message' => 'Register Berhasil. Cek email untuk OTP.',
            'user' => $user
        ], 201);
    }

    // 2. VERIFIKASI OTP
    public function verifyOtp(Request $request)
    {
        $request->validate([
            'email' => 'required|email',
            'otp' => 'required|string'
        ]);

        // Cek OTP di database
        $otpData = OtpCode::where('email', $request->email)
            ->where('otp', $request->otp)
            ->first();

        if (!$otpData) {
            return response()->json(['message' => 'OTP Salah'], 400);
        }

        // Cek Expired
        if (Carbon::now()->greaterThan($otpData->expires_at)) {
            return response()->json(['message' => 'OTP Kadaluarsa'], 400);
        }

        // Jika Sukses, hapus OTP agar tidak bisa dipakai lagi
        $otpData->delete();

        // (Opsional) Update kolom email_verified_at di tabel user
        $user = User::where('email', $request->email)->first();
        if ($user) {
            $user->markEmailAsVerified();
        }

        return response()->json([
            'message' => 'Verifikasi Berhasil',
            'status' => true
        ], 200);
    }

    // 3. LOGIN
    public function login(Request $request)
    {
        $request->validate([
            'email' => 'required|email',
            'password' => 'required'
        ]);

        $user = User::where('email', $request->email)->first();

        // Cek user dan password
        if (!$user || !Hash::check($request->password, $user->password)) {
            return response()->json(['message' => 'Unauthorized'], 401);
        }

        // (Opsional) Cek apakah sudah verifikasi email
        if (!$user->email_verified_at) {
            return response()->json(['message' => 'Email belum diverifikasi'], 403);
        }

        // Buat Token Sanctum
        $token = $user->createToken('auth_token')->plainTextToken;

        return response()->json([
            'message' => 'Login Berhasil',
            'access_token' => $token,
            'token_type' => 'Bearer',
            'user' => $user
        ]);
    }
}
